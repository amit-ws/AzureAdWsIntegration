package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.KeyUnavailableException;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentHoldRepository;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The hold store (intent-authZ MVP, piece 8): a hold is kept as exact bytes sealed with a keyed MAC, with the call's
 * arguments and policy request encrypted beside it, and nothing is trusted or released unless it matches those bytes:
 * not an edit made without the key, not an edited plain column, not incomplete or unknown sealed values.
 *
 * <p>The repository is a mock over an in-memory map that enforces the table's two unique keys (the house pattern); the
 * real table, its keys and its guarded updates are exercised by {@link HoldStoreDatabaseTest}.
 */
class HoldStoreTest {

    private static final Instant NOW = Instant.parse("2026-11-29T10:00:00Z");
    private static final LocalDateTime NOW_UTC = LocalDateTime.of(2026, 11, 29, 10, 0, 0);
    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String ARGS = "{\"quantity\":7777,\"side\":\"BUY\",\"symbol\":\"TSLA\"}";
    private static final String PDP = "{\"action\":\"toolCall\",\"customAttributes\":{\"intentTaskValid\":true}}";

    private final Map<UUID, IntentHoldEntity> rows = new LinkedHashMap<>();
    private IntentHoldRepository repository;
    private SecretCryptoService crypto;
    private HoldKeys keys;
    private IntentProperties props;
    private HoldStore store;
    private UUID taskId;

    @BeforeEach
    void setUp() {
        rows.clear();
        repository = mock(IntentHoldRepository.class);
        when(repository.save(any())).thenAnswer(inv -> {
            IntentHoldEntity e = inv.getArgument(0);
            boolean clash = rows.values().stream().anyMatch(r -> !r.getId().equals(e.getId())
                    && r.getTaskId().equals(e.getTaskId())
                    && ((e.getCallMac() != null && e.getCallMac().equals(r.getCallMac()))
                    || (e.getBudgetSlot() != null && e.getBudgetSlot().equals(r.getBudgetSlot()))));
            if (clash) {
                throw new DataIntegrityViolationException("duplicate key value violates unique constraint");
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

        crypto = TestCrypto.crypto();
        props = new IntentProperties();
        keys = TestHoldKeys.of(crypto, "tenant-a");
        store = new HoldStore(repository, crypto, keys, props, TestHoldKeys.chains(rows, crypto, keys));
        taskId = UUID.randomUUID();
    }

    // ── Builders ───────────────────────────────────────────────────────────────────────────────────────────

    private String callMac(String argsJson) {
        return keys.callId(taskId, ("call:" + argsJson).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private NewHold call(String argsJson) {
        return new NewHold("tenant-a", taskId, TASK_S256, "sub-1", "https://idp.example/realms/r", HoldKind.CALL,
                HoldCard.CHANGE_IN_RESEARCH, List.of("CHANGE_IN_RESEARCH", "POLICY"), List.of("ask-rule"), "TOOL",
                "broker_place_order", "broker", "place_order", "MCP", "advisor", "agent-id-1", "session-1", true,
                callMac(argsJson), argsJson, PDP, new HoldEnvelope.Flags(false, null, false, false, false, "WRITE"), null,
                "quantity", "an order in a research request", "corr-1", "trace-1");
    }

    private NewHold budgetWithoutCall() {
        return new NewHold("tenant-a", taskId, TASK_S256, "sub-1", "https://idp.example/realms/r", HoldKind.BUDGET,
                HoldCard.BUDGET, List.of(), List.of("intent-call-budget"), "SKILL", "news.sentiment", null, null, "A2A",
                "advisor", null, null, false, null, null, null,
                new HoldEnvelope.Flags(false, null, false, true, false, "READ"), null, null, "needs more lookups", "corr-2",
                null);
    }

    private NewHold budgetWithCall() {
        NewHold c = call(ARGS);
        return new NewHold(c.tenant(), c.taskId(), c.taskS256(), c.ownerSub(), c.ownerIdp(), HoldKind.BUDGET,
                HoldCard.BUDGET, List.of(), List.of("intent-call-budget"), "TOOL", "alphavantage_GLOBAL_QUOTE",
                "alphavantage", "GLOBAL_QUOTE", "MCP", c.actorKey(), c.agentId(), c.sessionId(), false, c.callMac(),
                c.argsJson(), c.pdpRequestJson(), new HoldEnvelope.Flags(false, null, false, true, false, "READ"), null,
                null, "needs more lookups", "corr-3", null);
    }

    private IntentHoldEntity row(UUID id) {
        return rows.get(id);
    }

    /** Re-seals edited bytes with the gateway's own key: what only someone holding the key could do. */
    private void reseal(UUID id, String json) {
        row(id).setHoldJson(json);
        row(id).setHoldMac(keys.seal(row(id).getKeyId(), json));
    }

    // ── Creating ───────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a held call is stored as sealed bytes; its arguments and policy request only encrypted")
    void createCall() {
        HoldStore.Created c = store.create(call(ARGS), NOW);

        assertThat(c.created()).isTrue();
        IntentHoldEntity r = row(c.hold().id());
        assertThat(r.getKind()).isEqualTo("CALL");
        assertThat(r.getCard()).isEqualTo("CHANGE_IN_RESEARCH");
        assertThat(r.getStatus()).isEqualTo("PENDING");
        assertThat(r.getBudgetSlot()).isNull();
        assertThat(r.getCallMac()).isEqualTo(callMac(ARGS));
        assertThat(r.getKeyId()).as("sealed with the tenant's active key, which it names")
                .isEqualTo(crypto.activeKeyId("tenant-a"));
        // Sealed, so no plain text at all: the sealed part is letters only, with not one quote of the call's JSON.
        assertThat(r.getArgsEnc()).startsWith("ENCv2:" + r.getKeyId() + ":");
        assertThat(r.getArgsEnc().substring(("ENCv2:" + r.getKeyId() + ":").length())).doesNotContain("\"")
                .doesNotContain("{");
        assertThat(r.getPdpRequestEnc()).startsWith("ENCv2:" + r.getKeyId() + ":").doesNotContain("toolCall");
        assertThat(TaskFixtures.readableValues(r.getHoldJson())).isNotEmpty()
                .noneMatch(v -> v.contains("7777") || v.contains("BUY") || v.contains("TSLA"));
        assertThat(r.getHoldMac()).isEqualTo(keys.seal(r.getKeyId(), r.getHoldJson()))
                .isNotEqualTo(CanonicalJson.s256(r.getHoldJson()));
        assertThat(r.getAskPolicies()).isEqualTo("ask-rule");
        assertThat(r.getCreatedAt()).isEqualTo(NOW_UTC);
        assertThat(r.getExpiresAt()).isEqualTo(NOW_UTC.plusMinutes(10));
        assertThat(r.getCorrelationId()).isEqualTo("corr-1");
        assertThat(r.getTraceIdHint()).isEqualTo("trace-1");

        HoldEnvelope env = c.hold().envelope();
        assertThat(env.id()).isEqualTo(c.hold().id().toString());
        assertThat(env.task()).isEqualTo(new HoldEnvelope.Task(taskId.toString(), TASK_S256));
        assertThat(env.call().mac()).isEqualTo(r.getCallMac());
        assertThat(env.call().argsMac()).isEqualTo(keys.argsId(r.getKeyId(), c.hold().id(), ARGS));
        assertThat(env.call().pdpMac()).isEqualTo(keys.pdpId(r.getKeyId(), c.hold().id(), PDP));
        assertThat(env.reason()).isEqualTo("an order in a research request");
        assertThat(env.correlationId()).isEqualTo("corr-1");
        assertThat(env.traceId()).isEqualTo("trace-1");
        assertThat(env.askedBy()).containsExactly("ask-rule");
        assertThat(env.asks()).containsExactly("CHANGE_IN_RESEARCH", "POLICY");
        assertThat(env.actor()).isEqualTo(new HoldEnvelope.Actor("advisor", "agent-id-1", "session-1", true));
        assertThat(env.retypeArg()).isEqualTo("quantity");
        assertThat(env.exp() - env.iat()).isEqualTo(600);
        assertThat(c.hold().expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(10)));
    }

    @Test
    @DisplayName("a 'continue?' takes the task's one waiting slot; without a call it stores no arguments")
    void createBudget() {
        HoldStore.Created q = store.create(budgetWithoutCall(), NOW);
        IntentHoldEntity r = row(q.hold().id());
        assertThat(r.getBudgetSlot()).isEqualTo(1);
        assertThat(r.getCallMac()).isNull();
        assertThat(r.getArgsEnc()).isNull();
        assertThat(r.getPdpRequestEnc()).isNull();
        assertThat(q.hold().envelope().call()).isNull();
        assertThat(store.verify(q.hold().id()).result()).isEqualTo(HoldCheck.Result.VALID);

        taskId = UUID.randomUUID();
        HoldStore.Created withCall = store.create(budgetWithCall(), NOW);
        assertThat(row(withCall.hold().id()).getBudgetSlot()).isEqualTo(1);
        assertThat(withCall.hold().envelope().call()).isNotNull();
        assertThat(store.verify(withCall.hold().id()).result()).isEqualTo(HoldCheck.Result.VALID);
    }

    @Test
    @DisplayName("a parallel step that stored the same call (or the waiting question) first wins; no second row")
    void raceWinners() {
        HoldStore.Created first = store.create(call(ARGS), NOW);
        HoldStore.Created again = store.create(call(ARGS), NOW);
        assertThat(again.created()).isFalse();
        assertThat(again.hold().id()).isEqualTo(first.hold().id());
        assertThat(again.hold().envelope()).isNull();

        HoldStore.Created q1 = store.create(budgetWithoutCall(), NOW);
        HoldStore.Created q2 = store.create(budgetWithoutCall(), NOW);
        assertThat(q2.created()).isFalse();
        assertThat(q2.hold().id()).isEqualTo(q1.hold().id());
        assertThat(rows).hasSize(2);
    }

    @Test
    @DisplayName("a storage failure with no winning row is passed on, not swallowed")
    void otherFailuresPassOn() {
        doThrow(new IllegalStateException("db down")).when(repository).save(any());
        assertThatThrownBy(() -> store.create(call(ARGS), NOW)).hasMessage("db down");
        assertThatThrownBy(() -> store.create(budgetWithoutCall(), NOW)).hasMessage("db down");
    }

    @Test
    @DisplayName("an incomplete or oversized hold is refused before anything is stored")
    void validation() {
        NewHold ok = call(ARGS);
        List<UnaryOperator<NewHold>> broken = new ArrayList<>();
        broken.add(h -> null);
        broken.add(h -> with(h, "tenant", " "));
        broken.add(h -> with(h, "taskId", null));
        broken.add(h -> with(h, "taskS256", "not-a-fingerprint"));
        broken.add(h -> with(h, "ownerSub", null));
        broken.add(h -> with(h, "ownerIdp", ""));
        broken.add(h -> with(h, "kind", null));
        broken.add(h -> with(h, "card", null));
        broken.add(h -> with(h, "asks", null));
        broken.add(h -> with(h, "askedBy", null));
        broken.add(h -> with(h, "askedBy", List.of(" ")));
        broken.add(h -> with(h, "askedBy", java.util.Collections.nCopies(33, "r")));
        broken.add(h -> with(h, "capabilityType", "TOOL-TOO-LONG-NAME"));
        broken.add(h -> with(h, "publicName", "x".repeat(513)));
        broken.add(h -> with(h, "actorKey", null));
        broken.add(h -> with(h, "serverName", "s".repeat(513)));
        broken.add(h -> with(h, "argsJson", null));
        broken.add(h -> with(h, "callMac", "short"));
        broken.add(h -> with(with(with(h, "callMac", null), "argsJson", null), "pdpRequestJson", null));
        broken.add(h -> with(h, "flags", null));
        for (UnaryOperator<NewHold> b : broken) {
            NewHold bad = b.apply(ok);
            assertThatThrownBy(() -> store.create(bad, NOW)).isInstanceOf(IllegalArgumentException.class);
        }
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("long free-text columns are cut, an oversized trace id is dropped")
    void columnsCut() {
        NewHold h = with(with(with(call(ARGS), "reason", "r".repeat(300)), "correlationId", "c".repeat(80)),
                "traceIdHint", "t".repeat(129));
        IntentHoldEntity r = row(store.create(h, NOW).hold().id());
        assertThat(r.getReason()).hasSize(256);
        assertThat(r.getCorrelationId()).hasSize(64);
        assertThat(r.getTraceIdHint()).isNull();
    }

    // ── Verifying ──────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an intact hold verifies VALID; its fields come from the sealed bytes, only its status from the row")
    void verifyValid() {
        HoldStore.Created c = store.create(call(ARGS), NOW);
        row(c.hold().id()).setStatus("REJECTED");
        HoldCheck check = store.verify(c.hold().id());
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        assertThat(check.hold().envelope()).isEqualTo(c.hold().envelope());
        assertThat(check.hold().status()).isEqualTo(HoldStatus.REJECTED);
        assertThat(check.hold().expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(10)));
        assertThat(check.hold().callMac()).isEqualTo(callMac(ARGS));
        assertThat(store.verify(null).result()).isEqualTo(HoldCheck.Result.NONE);
        assertThat(store.verify(UUID.randomUUID()).result()).isEqualTo(HoldCheck.Result.NONE);
    }

    @Test
    @DisplayName("Build order step 35: a hold made before labels were recorded still reads, with no label; a recorded "
            + "label must be an id and a version")
    void formatOneHoldsStayReadableWithNoLabel() throws Exception {
        UUID a = store.create(call(ARGS), NOW).hold().id();
        com.fasterxml.jackson.databind.node.ObjectNode tree = (com.fasterxml.jackson.databind.node.ObjectNode)
                new com.fasterxml.jackson.databind.ObjectMapper().readTree(row(a).getHoldJson());
        assertThat(tree.get("v").intValue()).isEqualTo(HoldStore.FORMAT_VERSION);
        assertThat(tree.has("label")).as("a hold now records the label it was checked with").isTrue();
        // Build order step 87: a hold made before then never recorded a value to type again, nor the asking agent's
        // own identity. It reads as recording neither.
        assertThat(tree.has("retypes")).isTrue();
        assertThat(tree.get("actor").has("workload")).isTrue();
        // Build order step 113: a hold made before then never recorded values from earlier messages.
        assertThat(tree.has("earlier")).isTrue();
        tree.remove("earlier");
        com.fasterxml.jackson.databind.node.ObjectNode fourth = tree.deepCopy();
        fourth.put("v", HoldStore.FOURTH_FORMAT);
        reseal(a, new String(CanonicalJson.bytes(fourth), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a format 4 hold never records a value to type again")
                .isEqualTo(HoldCheck.Result.EDITED);
        fourth.remove("retypes");
        ((com.fasterxml.jackson.databind.node.ObjectNode) fourth.get("actor")).remove("workload");
        reseal(a, new String(CanonicalJson.bytes(fourth), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a hold made before step 87 still reads")
                .isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.verify(a).hold().envelope().retypes()).isEmpty();
        assertThat(store.verify(a).hold().envelope().actor().workload()).isNull();
        ((com.fasterxml.jackson.databind.node.ObjectNode) fourth.get("actor")).putNull("workload");
        reseal(a, new String(CanonicalJson.bytes(fourth), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a format 4 hold never records the asking agent's own identity")
                .isEqualTo(HoldCheck.Result.EDITED);
        fourth.put("v", HoldStore.FIFTH_FORMAT);
        reseal(a, new String(CanonicalJson.bytes(fourth), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a format 5 hold always lists its values to type again")
                .isEqualTo(HoldCheck.Result.EDITED);
        tree.remove("retypes");
        ((com.fasterxml.jackson.databind.node.ObjectNode) tree.get("actor")).remove("workload");
        // Build order step 74: a hold made before then never flagged a pasted value. It reads as flagging none.
        com.fasterxml.jackson.databind.node.ObjectNode third = tree.deepCopy();
        third.put("v", HoldStore.THIRD_FORMAT);
        reseal(a, new String(CanonicalJson.bytes(third), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a format 3 hold never flags a pasted value")
                .isEqualTo(HoldCheck.Result.EDITED);
        ((com.fasterxml.jackson.databind.node.ObjectNode) third.get("flags")).remove("pastedValue");
        reseal(a, new String(CanonicalJson.bytes(third), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a hold made before step 74 still reads")
                .isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.verify(a).hold().envelope().flags().pastedValue()).isFalse();
        third.put("v", HoldStore.FOURTH_FORMAT);
        reseal(a, new String(CanonicalJson.bytes(third), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a format 4 hold always says whether a value was pasted")
                .isEqualTo(HoldCheck.Result.EDITED);
        ((com.fasterxml.jackson.databind.node.ObjectNode) tree.get("flags")).remove("pastedValue");
        // Build order step 69: a hold made before then never had the value-to-add field at all.
        com.fasterxml.jackson.databind.node.ObjectNode second = tree.deepCopy();
        second.remove("add");
        second.put("v", 2);
        reseal(a, new String(CanonicalJson.bytes(second), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a hold made before step 69 still reads").isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.verify(a).hold().envelope().add()).isNull();
        second.putNull("add");
        reseal(a, new String(CanonicalJson.bytes(second), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).as("a format 2 hold never names a value to add").isEqualTo(
                HoldCheck.Result.EDITED);
        tree.remove("label");
        tree.remove("add");
        tree.put("v", HoldStore.FIRST_FORMAT);
        reseal(a, new String(CanonicalJson.bytes(tree), java.nio.charset.StandardCharsets.UTF_8));
        HoldCheck check = store.verify(a);
        assertThat(check.result()).as("a hold made before step 35 still reads").isEqualTo(HoldCheck.Result.VALID);
        assertThat(check.hold().envelope().v()).isEqualTo(HoldStore.FIRST_FORMAT);
        assertThat(check.hold().envelope().label()).isNull();
        // A hold of format 2 or later may name a label only as an id and a version of 1 or more.
        tree.put("v", HoldStore.FOURTH_FORMAT);
        tree.putNull("add");
        ((com.fasterxml.jackson.databind.node.ObjectNode) tree.get("flags")).put("pastedValue", false);
        tree.putObject("label").put("id", "not-an-id").put("version", 1);
        reseal(a, new String(CanonicalJson.bytes(tree), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
        tree.putObject("label").put("id", UUID.randomUUID().toString()).put("version", 0);
        reseal(a, new String(CanonicalJson.bytes(tree), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
        tree.putObject("label").put("id", UUID.randomUUID().toString()).put("version", 3);
        reseal(a, new String(CanonicalJson.bytes(tree), java.nio.charset.StandardCharsets.UTF_8));
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.verify(a).hold().envelope().label().version()).isEqualTo(3);
    }

    @Test
    @DisplayName("edited bytes without the key (re-hashed or not), another format, duplicate keys, a copied row: EDITED")
    void verifyEditedBytes() {
        UUID a = store.create(call(ARGS), NOW).hold().id();
        String json = row(a).getHoldJson();

        row(a).setHoldJson(json.replace("broker_place_order", "broker_cancel_order"));
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);

        String forged = json.replace("\"sub\":\"sub-1\"", "\"sub\":\"attacker\"");
        row(a).setHoldJson(forged);
        row(a).setHoldMac(CanonicalJson.s256(forged)); // an attacker without the key can only re-hash
        assertThat(store.verify(a).result()).as("re-hashed without the key").isEqualTo(HoldCheck.Result.EDITED);

        reseal(a, "{\"v\":1}");
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
        assertThat(json).contains("\"v\":7").contains("\"earlier\":null,");
        reseal(a, json.replace("\"v\":7", "\"v\":8"));
        assertThat(store.verify(a).result()).as("a format the gateway never wrote").isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"v\":7", "\"v\":6"));
        assertThat(store.verify(a).result()).as("build order step 113: a format 6 hold never says whether it uses "
                + "values from earlier messages").isEqualTo(HoldCheck.Result.EDITED);
        json = json.replace("\"earlier\":null,", "");
        reseal(a, json);
        assertThat(store.verify(a).result()).as("a format 7 hold always does").isEqualTo(HoldCheck.Result.EDITED);
        json = json.replace("\"v\":7", "\"v\":6");
        reseal(a, json);
        assertThat(store.verify(a).result()).as("a format 6 hold reads as it is, with none").isEqualTo(
                HoldCheck.Result.VALID);
        assertThat(store.verify(a).hold().envelope().earlier()).isNull();
        reseal(a, json.replace("\"v\":6", "\"v\":5"));
        assertThat(store.verify(a).result()).as("build order step 88: a format 5 tool call reads as it is")
                .isEqualTo(HoldCheck.Result.VALID);
        json = json.replace("\"v\":6", "\"v\":5");
        reseal(a, json.replace("\"v\":5", "\"v\":4"));
        assertThat(store.verify(a).result()).as("a format 4 hold never records a value to type again")
                .isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"v\":5", "\"v\":3"));
        assertThat(store.verify(a).result()).as("a format 3 hold never flags a pasted value")
                .isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"v\":5", "\"v\":2"));
        assertThat(store.verify(a).result()).as("a format 2 hold never names a value to add")
                .isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"v\":5", "\"v\":1"));
        assertThat(store.verify(a).result()).as("a format 1 hold never records a label")
                .isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replaceFirst("\\{", "{\"tenant\":\"tenant-b\","));
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"owner\":{\"idp\":\"https://idp.example/realms/r\",\"sub\":\"sub-1\"}",
                "\"owner\":null"));
        assertThat(store.verify(a).result()).as("an incomplete hold").isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"NO_SUCH_CARD\""));
        assertThat(store.verify(a).result()).as("an unknown value").isEqualTo(HoldCheck.Result.EDITED);

        reseal(a, json);
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.VALID);

        UUID b = store.create(call("{\"symbol\":\"F\"}"), NOW).hold().id();
        row(b).setHoldJson(row(a).getHoldJson());
        row(b).setHoldMac(row(a).getHoldMac());
        assertThat(store.verify(b).result()).as("a copied row").isEqualTo(HoldCheck.Result.EDITED);
    }

    @Test
    @DisplayName("any plain column that no longer matches its sealed value (or an unknown status): EDITED")
    void verifyEditedColumns() {
        Map<String, Consumer<IntentHoldEntity>> edits = new LinkedHashMap<>();
        edits.put("tenant", r -> r.setWsTenantName("tenant-b"));
        edits.put("task", r -> r.setTaskId(UUID.randomUUID()));
        edits.put("task fingerprint", r -> r.setTaskS256(CanonicalJson.s256("other")));
        edits.put("owner", r -> r.setOwnerSub("attacker"));
        edits.put("owner idp", r -> r.setOwnerIdp("https://evil.example"));
        edits.put("kind", r -> r.setKind("BUDGET"));
        edits.put("card", r -> r.setCard("POLICY"));
        edits.put("capability type", r -> r.setCapabilityType("SKILL"));
        edits.put("public name", r -> r.setPublicName("broker_cancel_order"));
        edits.put("server", r -> r.setServerName("other"));
        edits.put("original", r -> r.setOriginalName("cancel_order"));
        edits.put("protocol", r -> r.setProtocol("A2A"));
        edits.put("actor", r -> r.setActorKey("someone-else"));
        edits.put("call", r -> r.setCallMac(callMac("other")));
        edits.put("asking rules", r -> r.setAskPolicies("admin-other"));
        edits.put("reason", r -> r.setReason("something else"));
        edits.put("correlation", r -> r.setCorrelationId("corr-x"));
        edits.put("trace", r -> r.setTraceIdHint("trace-x"));
        edits.put("budget slot", r -> r.setBudgetSlot(1));
        edits.put("created", r -> r.setCreatedAt(r.getCreatedAt().minusMinutes(1)));
        edits.put("expiry", r -> r.setExpiresAt(r.getExpiresAt().plusDays(1)));
        edits.put("status", r -> r.setStatus("NO_SUCH_STATUS"));
        edits.forEach((what, edit) -> {
            UUID id = store.create(call("{\"symbol\":\"" + what.replace(' ', '_') + "\"}"), NOW).hold().id();
            assertThat(store.verify(id).result()).as(what + " before").isEqualTo(HoldCheck.Result.VALID);
            edit.accept(row(id));
            assertThat(store.verify(id).result()).as(what).isEqualTo(HoldCheck.Result.EDITED);
        });
    }

    @Test
    @DisplayName("the arguments and policy request come back exactly, but only for a verified hold with a call")
    void decryptedCopies() {
        UUID id = store.create(call(ARGS), NOW).hold().id();
        HoldCheck check = store.verify(id);
        assertThat(store.argsJson(check)).contains(ARGS);
        assertThat(store.policyRequestJson(check)).contains(PDP);

        assertThat(store.argsJson(null)).isEmpty();
        assertThat(store.argsJson(HoldCheck.of(HoldCheck.Result.EDITED))).isEmpty();
        UUID q = store.create(budgetWithoutCall(), NOW).hold().id();
        assertThat(store.argsJson(store.verify(q))).isEmpty();
        assertThat(store.policyRequestJson(store.verify(q))).isEmpty();
    }

    @Test
    @DisplayName("a stored copy that isn't encrypted, was swapped, re-encrypted with other values or broken: not used")
    void tamperedCopies() {
        UUID id = store.create(call(ARGS), NOW).hold().id();
        HoldCheck check = store.verify(id);
        String args = row(id).getArgsEnc();
        String pdp = row(id).getPdpRequestEnc();

        row(id).setArgsEnc(HoldStore.ARGS_WRAPPER + ARGS);
        assertThat(store.argsJson(check)).isEmpty();

        row(id).setArgsEnc(pdp);
        assertThat(store.argsJson(check)).isEmpty();

        row(id).setArgsEnc(crypto.encrypt("tenant-a",
                HoldStore.ARGS_WRAPPER + "{\"quantity\":1,\"side\":\"BUY\",\"symbol\":\"TSLA\"}"));
        assertThat(store.argsJson(check)).isEmpty();

        row(id).setArgsEnc(TestCrypto.crypto().encrypt("tenant-a", HoldStore.ARGS_WRAPPER + ARGS));
        assertThat(store.argsJson(check)).as("sealed by another gateway's key").isEmpty();

        row(id).setArgsEnc(crypto.encrypt("tenant-b", HoldStore.ARGS_WRAPPER + ARGS));
        assertThat(store.argsJson(check)).as("the same arguments, sealed as another tenant's").isEmpty();

        row(id).setArgsEnc("ENCv2:" + row(id).getKeyId() + ":not-base64!");
        assertThat(store.argsJson(check)).isEmpty();

        row(id).setArgsEnc("ENCv1:not-base64!");
        assertThat(store.argsJson(check)).isEmpty();

        row(id).setArgsEnc(args);
        assertThat(store.argsJson(check)).contains(ARGS);

        row(id).setPdpRequestEnc(args);
        assertThat(store.policyRequestJson(check)).isEmpty();
    }

    // ── Status changes ─────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("answering a hold takes the verified hold and is bound to its sealed expiry; only the winner gets true")
    void transitions() {
        UUID id = store.create(call(ARGS), NOW).hold().id();
        HoldCheck check = store.verify(id);
        LocalDateTime sealedExp = NOW_UTC.plusMinutes(10);
        when(repository.markExecuting(eq(id), any(), eq(NOW_UTC), eq(sealedExp))).thenReturn(1, 0);
        assertThat(store.startExecuting(check, "approved", NOW)).isTrue();
        assertThat(store.startExecuting(check, "approved", NOW)).isFalse();

        when(repository.markClosed(eq(id), eq("REJECTED"), any(), eq(NOW_UTC), eq(sealedExp))).thenReturn(1);
        assertThat(store.close(check, HoldStatus.REJECTED, "declined", NOW)).isTrue();

        UUID q = store.create(budgetWithoutCall(), NOW).hold().id();
        when(repository.markContinued(eq(q), any(), eq(NOW_UTC), eq(sealedExp))).thenReturn(1);
        assertThat(store.continueWithoutCall(store.verify(q), "continued", NOW)).isTrue();
        assertThatThrownBy(() -> store.continueWithoutCall(check, "continued", NOW))
                .as("a held call is answered by running it").isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> store.startExecuting(HoldCheck.of(HoldCheck.Result.EDITED), "x", NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> store.close(null, HoldStatus.REJECTED, "x", NOW))
                .isInstanceOf(IllegalArgumentException.class);

        when(repository.markFinished(eq(id), eq("DONE"), any(), any())).thenReturn(1);
        assertThat(store.finish(id, HoldStatus.DONE, "ran", NOW)).isTrue();
        when(repository.markExpired(eq(id), any(), any())).thenReturn(0);
        assertThat(store.expire(id, "expired", NOW)).isFalse();
        when(repository.markCancelledForTask(eq(taskId), any(), any())).thenReturn(3);
        assertThat(store.cancelPendingForTask(taskId, "stopped", NOW)).isEqualTo(3);
        Instant booted = NOW.minusSeconds(30);
        when(repository.markUnknownAfterRestart(any(), eq(NOW_UTC), eq(NOW_UTC.minusSeconds(30)))).thenReturn(2);
        assertThat(store.markUnknownAfterRestart("restart", NOW, booted)).isEqualTo(2);

        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        store.startExecuting(check, "r".repeat(300), NOW);
        verify(repository, times(3)).markExecuting(eq(id), reason.capture(), any(), any());
        assertThat(reason.getValue()).hasSize(256);
    }

    @Test
    @DisplayName("a run can only finish as DONE, FAILED or OUTCOME_UNKNOWN; a waiting hold only closes as declined or stopped")
    void transitionStatusesChecked() {
        UUID id = store.create(call(ARGS), NOW).hold().id();
        HoldCheck check = store.verify(id);
        for (HoldStatus s : new HoldStatus[]{null, HoldStatus.PENDING, HoldStatus.EXECUTING, HoldStatus.REJECTED,
                HoldStatus.EXPIRED, HoldStatus.CANCELLED}) {
            assertThatThrownBy(() -> store.finish(id, s, "x", NOW)).isInstanceOf(IllegalArgumentException.class);
        }
        for (HoldStatus s : new HoldStatus[]{null, HoldStatus.PENDING, HoldStatus.EXECUTING, HoldStatus.DONE,
                HoldStatus.FAILED, HoldStatus.OUTCOME_UNKNOWN, HoldStatus.EXPIRED}) {
            assertThatThrownBy(() -> store.close(check, s, "x", NOW)).isInstanceOf(IllegalArgumentException.class);
        }
        verify(repository, never()).markFinished(any(), any(), any(), any());
        verify(repository, never()).markClosed(any(), any(), any(), any(), any());
    }

    // ── Lookups, the sweep, startup ────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("lookups ask for the right rows (live ones for counts and the panel) and return views without bytes")
    void lookups() {
        assertThat(store.findForCall(null, "x")).isEmpty();
        assertThat(store.findForCall(taskId, null)).isEmpty();
        assertThat(store.pendingQuestion(null)).isEmpty();
        verify(repository, never()).findByTaskIdAndCallMac(any(), any());
        verify(repository, never()).findByTaskIdAndBudgetSlot(any(), anyInt());

        UUID id = store.create(call(ARGS), NOW).hold().id();
        assertThat(store.findForCall(taskId, callMac(ARGS))).hasValueSatisfying(h -> {
            assertThat(h.id()).isEqualTo(id);
            assertThat(h.envelope()).isNull();
        });
        store.pendingCallCount(taskId, NOW);
        verify(repository).countByTaskIdAndKindAndStatusAndExpiresAtAfter(taskId, "CALL", "PENDING", NOW_UTC);
        store.callHoldCount(taskId);
        verify(repository).countByTaskIdAndKind(taskId, "CALL");
    }

    @Test
    @DisplayName("a row with a value the gateway doesn't know never stops the sweep or the panel: expired unread, skipped")
    void unreadableRows() {
        IntentHoldEntity good = row(store.create(call(ARGS), NOW).hold().id());
        IntentHoldEntity bad = row(store.create(call("{\"symbol\":\"F\"}"), NOW).hold().id());
        bad.setKind("NO_SUCH_KIND");
        when(repository.findTop200ByStatusAndExpiresAtLessThanEqualOrderByExpiresAtAsc(eq("PENDING"), any()))
                .thenReturn(List.of(bad, good));
        when(repository.findByWsTenantNameAndOwnerSubAndStatusAndExpiresAtAfterOrderByCreatedAtAsc(eq("tenant-a"),
                eq("sub-1"), eq("PENDING"), eq(NOW_UTC))).thenReturn(List.of(bad, good));

        List<StoredHold> overdue = store.expiredPending(NOW);
        assertThat(overdue).extracting(StoredHold::id).containsExactly(good.getId());
        verify(repository).markExpired(eq(bad.getId()), any(), eq(NOW_UTC));
        assertThat(store.pendingForOwner("tenant-a", "sub-1", NOW)).extracting(StoredHold::id)
                .containsExactly(good.getId());
    }

    @Test
    @DisplayName("the gateway won't start without both unique keys, whatever state it starts in")
    void constraintsChecked() {
        when(repository.countHoldConstraints()).thenReturn(3L);
        store.checkConstraints();
        when(repository.countHoldConstraints()).thenReturn(2L); // build order step 69: the value-to-add key is the third
        assertThatThrownBy(store::checkConstraints).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("unique keys");

        props.setEnabled(false);
        assertThatThrownBy(store::checkConstraints).as("starting in Off").isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("unique keys");
    }

    @Test
    @DisplayName("a key rotation: a hold sealed before it still verifies and its copies still open; new holds use the "
            + "new key (step 55)")
    void rotationKeepsOlderHolds() {
        HoldStore.Created before = store.create(call(ARGS), NOW);
        String oldKey = row(before.hold().id()).getKeyId();

        KeyRingRotation r = rotate();
        assertThat(r.retired()).isEqualTo(oldKey);

        HoldCheck check = store.verify(before.hold().id());
        assertThat(check.result()).as("sealed before the rotation").isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.argsJson(check)).contains(ARGS);
        assertThat(store.policyRequestJson(check)).contains(PDP);

        taskId = UUID.randomUUID();
        HoldStore.Created after = store.create(call("{\"quantity\":3,\"side\":\"SELL\",\"symbol\":\"TSLA\"}"), NOW);
        IntentHoldEntity a = row(after.hold().id());
        assertThat(a.getKeyId()).isEqualTo(r.current()).isNotEqualTo(oldKey);
        assertThat(a.getArgsEnc()).startsWith("ENCv2:" + r.current() + ":");
        assertThat(store.verify(after.hold().id()).result()).isEqualTo(HoldCheck.Result.VALID);
        assertThat(row(before.hold().id()).getKeyId()).as("an older hold keeps naming its own key").isEqualTo(oldKey);
    }

    @Test
    @DisplayName("a hold naming a key the gateway doesn't have, another of its tenant's keys, or no key counts as "
            + "changed and is never used (step 55)")
    void holdNamingAnotherKey() {
        UUID id = store.create(call(ARGS), NOW).hold().id();
        String own = row(id).getKeyId();

        row(id).setKeyId("dk-20261220-ZZZZZZZZ");
        assertThat(store.verify(id).result()).isEqualTo(HoldCheck.Result.EDITED);

        KeyRingRotation r = rotate();
        row(id).setKeyId(r.current());
        assertThat(store.verify(id).result()).as("relabelled with the tenant's newer key").isEqualTo(HoldCheck.Result.EDITED);

        row(id).setKeyId(null);
        assertThat(store.verify(id).result()).as("relabelled as made before keys had ids, with no old key setting")
                .isEqualTo(HoldCheck.Result.EDITED);

        row(id).setKeyId(own);
        HoldCheck check = store.verify(id);
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        row(id).setArgsEnc(crypto.encryptWith(r.current(), "tenant-a", HoldStore.ARGS_WRAPPER + ARGS));
        assertThat(store.argsJson(check)).as("the same arguments sealed with another key of the tenant: not this "
                + "hold's copy").isEmpty();
    }

    private record KeyRingRotation(String current, String retired) {
    }

    private KeyRingRotation rotate() {
        var r = crypto.keys().rotate("tenant-a", "admin", "a test rotation");
        return new KeyRingRotation(r.newKeyId(), r.retiredKeyId());
    }

    @Test
    @DisplayName("the seal and the fingerprints never mix: different keys and tags, bound to their hold, never a plain hash")
    void keyedFingerprints() {
        HoldKeys other = TestHoldKeys.of(TestCrypto.crypto(), "tenant-a");
        String k = keys.keyIdFor("tenant-a");
        String ok = other.keyIdFor("tenant-a");
        UUID a = UUID.randomUUID();
        byte[] bytes = ARGS.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertThat(keys.seal(k, ARGS)).hasSize(43).isEqualTo(keys.seal(k, ARGS)).isNotEqualTo(other.seal(ok, ARGS))
                .isNotEqualTo(CanonicalJson.s256(ARGS)).isNotEqualTo(keys.argsId(k, a, ARGS))
                .isNotEqualTo(keys.callId(taskId, bytes)).isNotEqualTo(keys.pdpId(k, a, ARGS));
        assertThat(keys.argsId(k, a, ARGS)).isNotEqualTo(keys.argsId(k, UUID.randomUUID(), ARGS))
                .isNotEqualTo(keys.pdpId(k, a, ARGS));
        assertThat(keys.callId(taskId, bytes)).isEqualTo(keys.callId(taskId, bytes))
                .isNotEqualTo(other.callId(taskId, bytes));
        assertThat(HoldKeys.same(keys.seal(k, ARGS), keys.seal(k, ARGS))).isTrue();
        assertThat(HoldKeys.same(keys.seal(k, ARGS), other.seal(ok, ARGS))).isFalse();
        assertThat(HoldKeys.same(null, keys.seal(k, ARGS))).isFalse();

        String before = keys.callId(taskId, bytes);
        String rotated = crypto.keys().rotate("tenant-a", "admin", "test").newKeyId();
        assertThat(keys.seal(rotated, ARGS)).as("another key of the same tenant seals differently")
                .isNotEqualTo(keys.seal(k, ARGS));
        assertThat(keys.callId(taskId, bytes)).as("a task's calls keep their identity across a rotation")
                .isEqualTo(before);
        assertThat(keys.callId(UUID.randomUUID(), bytes)).as("a new task's calls are keyed with the new key")
                .isNotEqualTo(before);
        assertThatThrownBy(() -> keys.seal(null, ARGS)).as("nothing opens what was sealed before keys had ids "
                + "unless the old key setting is set").isInstanceOf(KeyUnavailableException.class);
        assertThatThrownBy(() -> keys.seal("dk-20261220-ZZZZZZZZ", ARGS)).isInstanceOf(KeyUnavailableException.class);
    }

    @Test
    @DisplayName("arguments shaped like a hold never produce a valid seal (the fingerprint can't stand in for the seal)")
    void forgedHoldFromArguments() {
        UUID a = store.create(call(ARGS), NOW).hold().id();
        String forged = row(a).getHoldJson().replace("\"sub\":\"sub-1\"", "\"sub\":\"attacker\"");
        UUID b = store.create(call(forged), NOW).hold().id(); // an agent's "arguments" equal to the forged hold
        row(a).setHoldJson(forged);
        row(a).setHoldMac(store.verify(b).hold().envelope().call().argsMac());
        row(a).setOwnerSub("attacker");
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
    }

    @Test
    @DisplayName("an edit to a sealed-only value (no plain copy), or to a value and its copy together, is caught by the seal")
    void sealAloneCatchesEdits() {
        UUID a = store.create(call(ARGS), NOW).hold().id();
        String json = row(a).getHoldJson();
        Map.of("\"ownCredentials\":true", "\"ownCredentials\":false",
                "\"retypeArg\":\"quantity\"", "\"retypeArg\":null",
                "\"askedBy\":[\"ask-rule\"]", "\"askedBy\":[]",
                "\"budgetReached\":false", "\"budgetReached\":true").forEach((from, to) -> {
                    assertThat(json).contains(from);
                    row(a).setHoldJson(json.replace(from, to)); // the seal untouched: no key
                    assertThat(store.verify(a).result()).as(to).isEqualTo(HoldCheck.Result.EDITED);
                });
        row(a).setHoldJson(json.replace("\"sub\":\"sub-1\"", "\"sub\":\"attacker\""));
        row(a).setOwnerSub("attacker");
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
    }

    @Test
    @DisplayName("sealed bytes that don't hang together are EDITED even when sealed: too long a life, a wrong card, a held prompt")
    void sealedBytesConsistent() {
        UUID a = store.create(call(ARGS), NOW).hold().id();
        String json = row(a).getHoldJson();
        long exp = NOW.getEpochSecond() + 600;
        reseal(a, json.replace("\"exp\":" + exp, "\"exp\":" + (exp + 86_400)));
        row(a).setExpiresAt(row(a).getExpiresAt().plusDays(1));
        assertThat(store.verify(a).result()).as("a day longer").isEqualTo(HoldCheck.Result.EDITED);
        row(a).setExpiresAt(row(a).getExpiresAt().minusDays(1));
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"BUDGET\""));
        row(a).setCard("BUDGET");
        assertThat(store.verify(a).result()).as("a continue card on a held call").isEqualTo(HoldCheck.Result.EDITED);
        row(a).setCard("CHANGE_IN_RESEARCH");
        // Build order step 87: a held call is a tool call or, from format 5, work handed to another agent; since
        // build order step 88 (format 6) a prompt or a resource read too, and nothing else.
        reseal(a, json.replace("\"type\":\"TOOL\"", "\"type\":\"SKILL\""));
        row(a).setCapabilityType("SKILL");
        assertThat(store.verify(a).result()).as("a held handover").isEqualTo(HoldCheck.Result.VALID);
        for (String type : List.of("PROMPT", "RESOURCE")) {
            reseal(a, json.replace("\"type\":\"TOOL\"", "\"type\":\"" + type + "\""));
            row(a).setCapabilityType(type);
            assertThat(store.verify(a).result()).as("a held " + type).isEqualTo(HoldCheck.Result.VALID);
            reseal(a, json.replace("\"type\":\"TOOL\"", "\"type\":\"" + type + "\"")
                    .replace("\"v\":7", "\"v\":5").replace("\"earlier\":null,", ""));
            assertThat(store.verify(a).result()).as("a format 5 hold never holds a " + type)
                    .isEqualTo(HoldCheck.Result.EDITED);
        }
        reseal(a, json.replace("\"type\":\"TOOL\"", "\"type\":\"RESOURCE_TEMPLATE\""));
        row(a).setCapabilityType("RESOURCE_TEMPLATE");
        assertThat(store.verify(a).result()).as("a held call of no kind that waits").isEqualTo(
                HoldCheck.Result.EDITED);
        // ... and only a held handover waits on the stopped-partway card (build order step 88).
        row(a).setCapabilityType("TOOL");
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"PEER_INTERRUPTED\""));
        row(a).setCard("PEER_INTERRUPTED");
        assertThat(store.verify(a).result()).as("a tool call on the stopped-partway card").isEqualTo(
                HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"PEER_INTERRUPTED\"")
                .replace("\"type\":\"TOOL\"", "\"type\":\"SKILL\""));
        row(a).setCapabilityType("SKILL");
        assertThat(store.verify(a).result()).as("a handover on it").isEqualTo(HoldCheck.Result.VALID);
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"PEER_INTERRUPTED\"")
                .replace("\"type\":\"TOOL\"", "\"type\":\"SKILL\"").replace("\"v\":7", "\"v\":5")
                .replace("\"earlier\":null,", ""));
        assertThat(store.verify(a).result()).as("never in format 5").isEqualTo(HoldCheck.Result.EDITED);
        // ... and only a held tool call waits on the card for an answer to release (build order step 98).
        row(a).setCapabilityType("TOOL");
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"ANSWER_HELD\""));
        row(a).setCard("ANSWER_HELD");
        assertThat(store.verify(a).result()).as("a tool call's answer held").isEqualTo(HoldCheck.Result.VALID);
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"ANSWER_HELD\"")
                .replace("\"type\":\"TOOL\"", "\"type\":\"SKILL\""));
        row(a).setCapabilityType("SKILL");
        assertThat(store.verify(a).result()).as("a handover's answer held").isEqualTo(HoldCheck.Result.EDITED);
        row(a).setCapabilityType("TOOL");
        reseal(a, json.replace("\"card\":\"CHANGE_IN_RESEARCH\"", "\"card\":\"ANSWER_HELD\"")
                .replace("\"v\":7", "\"v\":5").replace("\"earlier\":null,", ""));
        assertThat(store.verify(a).result()).as("never in format 5").isEqualTo(HoldCheck.Result.EDITED);
        row(a).setCard("CHANGE_IN_RESEARCH");
        row(a).setCapabilityType("TOOL");
        reseal(a, json);
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.VALID);
    }

    // ── Build order step 113: values from the person's earlier messages ─────────────────────────────────────

    private static NewHold with(NewHold h, HoldKind kind, HoldCard card, String capabilityType, EarlierUse earlier) {
        return new NewHold(h.tenant(), h.taskId(), h.taskS256(), h.ownerSub(), h.ownerIdp(), kind, card, h.asks(),
                h.askedBy(), capabilityType, h.publicName(), h.serverName(), h.originalName(), h.protocol(),
                h.actorKey(), h.agentId(), h.sessionId(), h.ownCredentials(), h.callMac(), h.argsJson(),
                h.pdpRequestJson(), h.flags(), h.label(), h.retypeArg(), h.reason(), h.correlationId(),
                h.traceIdHint(), h.addKey(), h.addValueJson(), h.addNeeds(), h.workload(), h.retypes(), earlier);
    }

    @Test
    @DisplayName("step 113: a held tool call records which earlier values it uses and what its card asks to pick, by "
            + "their places only, and reads them back; no other hold may, and a changed place is EDITED")
    void earlierValuesSealed() {
        EarlierUse use = new EarlierUse(List.of(new EarlierUse.Used(3, null), new EarlierUse.Used(1, "PAY-90314")),
                new EarlierUse.Pick(null, "order", 1, List.of(0, 1)));
        UUID a = store.create(with(call(ARGS), HoldKind.CALL, HoldCard.CHANGE_IN_RESEARCH, "TOOL", use), NOW).hold()
                .id();
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.verify(a).hold().envelope().earlier()).isEqualTo(use);
        String json = row(a).getHoldJson();
        assertThat(json).contains("\"held\":1");
        row(a).setHoldJson(json.replace("\"held\":1", "\"held\":0")); // the seal untouched: no key
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"held\":1", "\"held\":7"));
        assertThat(store.verify(a).result()).as("a pick that isn't one of its options").isEqualTo(
                HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"v\":7", "\"v\":6"));
        assertThat(store.verify(a).result()).as("never in format 6").isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"type\":\"TOOL\"", "\"type\":\"SKILL\""));
        row(a).setCapabilityType("SKILL");
        assertThat(store.verify(a).result()).as("never on a handover").isEqualTo(HoldCheck.Result.EDITED);
        row(a).setCapabilityType("TOOL");
        reseal(a, json);
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.VALID);

        for (NewHold wrong : List.of(with(call(ARGS), HoldKind.CALL, HoldCard.CHANGE_IN_RESEARCH, "SKILL", use),
                with(call(ARGS), HoldKind.CALL, HoldCard.CHANGE_IN_RESEARCH, "RESOURCE", use),
                with(call(ARGS), HoldKind.CALL, HoldCard.ANSWER_HELD, "TOOL", use),
                with(budgetWithCall(), HoldKind.BUDGET, HoldCard.BUDGET, "TOOL", use))) {
            assertThatThrownBy(() -> store.create(wrong, NOW)).as(wrong.card() + " " + wrong.capabilityType())
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("earlier messages");
        }
    }

    // ── Build order step 87: work handed to another agent ──────────────────────────────────────────────────

    private static final String SPIFFE = "spiffe://demo.example/agents/billing";

    private NewHold handover(String argsJson, String workload,
                             List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> retypes) {
        return new NewHold("tenant-a", taskId, TASK_S256, "sub-1", "https://idp.example/realms/r", HoldKind.CALL,
                HoldCard.HANDOVER, List.of("HANDOVER"), List.of("intent-handover-ask"), "SKILL", "refunds.refund",
                "refunds", "refund", "A2A", "billing", "agent-id-2", "session-2", false, callMac(argsJson), argsJson,
                PDP, new HoldEnvelope.Flags(false, null, false, false, false, "HANDOVER"), null, null,
                "work handed to another agent", "corr-5", null, null, null, null, workload, retypes);
    }

    private static com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype retype(String kind, String key,
                                                                                         String words) {
        return new com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype(kind, key, words);
    }

    private static final String REFUND = "{\"input\":\"Refund EUR 1,500.00 to IBAN GB82WEST12345698765432\"}";

    @Test
    @DisplayName("step 87: a held handover keeps the asking agent's verified identity and, by kind and words, each value "
            + "to type again: only a keyed fingerprint of each value, never the value")
    void handoverKeepsWhatToTypeAgain() {
        HoldStore.Created c = store.create(handover(REFUND, SPIFFE, List.of(
                retype("AMOUNT:EUR", "EUR:150000", "an amount of money"),
                retype("ACCOUNT", "gb82west12345698765432", "an account number"))), NOW);
        HoldEnvelope env = c.hold().envelope();
        assertThat(env.v()).isEqualTo(HoldStore.FORMAT_VERSION);
        assertThat(env.actor()).isEqualTo(new HoldEnvelope.Actor("billing", "agent-id-2", "session-2", false, SPIFFE));
        assertThat(env.retypes()).extracting(HoldEnvelope.Retype::kind, HoldEnvelope.Retype::words).containsExactly(
                org.assertj.core.groups.Tuple.tuple("AMOUNT:EUR", "an amount of money"),
                org.assertj.core.groups.Tuple.tuple("ACCOUNT", "an account number"));
        String json = row(c.hold().id()).getHoldJson();
        assertThat(json).doesNotContain("150000").doesNotContainIgnoringCase("gb82").doesNotContain("1,500");

        HoldCheck check = store.verify(c.hold().id());
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.retypeMatches(check, 0, "EUR:150000")).isTrue();
        assertThat(store.retypeMatches(check, 1, "gb82west12345698765432")).isTrue();
        assertThat(store.retypeMatches(check, 0, "EUR:150001")).as("another amount").isFalse();
        assertThat(store.retypeMatches(check, 1, "EUR:150000")).as("the right value in the wrong box").isFalse();
        assertThat(store.retypeMatches(check, 2, "EUR:150000")).as("no third box").isFalse();
        assertThat(store.retypeMatches(check, -1, "EUR:150000")).isFalse();
        assertThat(store.retypeMatches(check, 0, null)).isFalse();
        assertThat(store.retypeMatches(null, 0, "EUR:150000")).isFalse();
        assertThat(store.retypeMatches(store.verify(UUID.randomUUID()), 0, "EUR:150000")).isFalse();

        HoldEnvelope other = store.create(handover("{\"input\":\"Refund again\"}", SPIFFE,
                List.of(retype("AMOUNT:EUR", "EUR:150000", "an amount of money"))), NOW).hold().envelope();
        assertThat(other.retypes().get(0).mac()).as("each hold keys its own fingerprints")
                .isNotEqualTo(env.retypes().get(0).mac());

        HoldEnvelope plain = store.create(handover("{\"input\":\"Quote AI202\"}", " ".repeat(3), List.of()), NOW)
                .hold().envelope();
        assertThat(plain.actor().workload()).as("no verified identity").isNull();
        assertThat(plain.retypes()).isEmpty();
        assertThat(store.create(handover("{\"input\":\"Quote BA117\"}", "x".repeat(257), List.of()), NOW).hold()
                .envelope().actor().workload()).as("an identity too long to be one is not kept").isNull();
    }

    @Test
    @DisplayName("step 87: values to type again only on a held call, at most eight, each with its kind, words and "
            + "value; edited ones read EDITED")
    void handoverRetypesChecked() {
        List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> nine = new ArrayList<>();
        for (int i = 0; i < com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.MAX_RETYPES + 1; i++) {
            nine.add(retype("EMAIL", "x" + i + "@evil.example", "an email address"));
        }
        for (List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> bad : List.of(nine,
                List.of(retype(" ", "a@evil.example", "an email address")),
                List.of(retype("EMAIL", " ", "an email address")),
                List.of(retype("EMAIL", "a@evil.example", "")),
                List.of(retype("EMAIL", "a@evil.example", "w".repeat(65))))) {
            assertThatThrownBy(() -> store.create(handover(REFUND, SPIFFE, bad), NOW))
                    .isInstanceOf(IllegalArgumentException.class);
        }
        NewHold budget = budgetWithoutCall();
        NewHold budgetWithRetype = new NewHold(budget.tenant(), budget.taskId(), budget.taskS256(), budget.ownerSub(),
                budget.ownerIdp(), budget.kind(), budget.card(), budget.asks(), budget.askedBy(),
                budget.capabilityType(), budget.publicName(), budget.serverName(), budget.originalName(),
                budget.protocol(), budget.actorKey(), budget.agentId(), budget.sessionId(), budget.ownCredentials(),
                budget.callMac(), budget.argsJson(), budget.pdpRequestJson(), budget.flags(), budget.label(),
                budget.retypeArg(), budget.reason(), budget.correlationId(), budget.traceIdHint(), null, null, null,
                null, List.of(retype("EMAIL", "a@evil.example", "an email address")));
        assertThatThrownBy(() -> store.create(budgetWithRetype, NOW)).as("a question carries no call to type again")
                .isInstanceOf(IllegalArgumentException.class);
        verify(repository, never()).save(any());

        UUID a = store.create(handover(REFUND, SPIFFE, List.of(retype("EMAIL", "a@evil.example",
                "an email address"))), NOW).hold().id();
        String json = row(a).getHoldJson();
        HoldEnvelope env = store.verify(a).hold().envelope();
        String mac = env.retypes().get(0).mac();
        row(a).setHoldJson(json.replace("\"an email address\"", "\"a web link\""));
        assertThat(store.verify(a).result()).as("edited without the key").isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace(mac, "not-a-fingerprint"));
        assertThat(store.verify(a).result()).as("a value that isn't a fingerprint").isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"words\":\"an email address\"", "\"words\":\"" + "w".repeat(65) + "\""));
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.EDITED);
        reseal(a, json.replace("\"type\":\"SKILL\"", "\"type\":\"RESOURCE_TEMPLATE\""));
        row(a).setCapabilityType("RESOURCE_TEMPLATE");
        assertThat(store.verify(a).result()).as("a step of no kind that waits").isEqualTo(HoldCheck.Result.EDITED);
        row(a).setCapabilityType("SKILL");
        reseal(a, json);
        assertThat(store.verify(a).result()).isEqualTo(HoldCheck.Result.VALID);
    }

    // ── Build order step 24: the cards of several requests at once (My requests) ───────────────────────────

    @Test
    @DisplayName("step 24: the cards of several of one person's requests at once, by request, each checked as a list "
            + "checks it; a changed card is still returned as changed (the caller leaves it out), never as valid")
    void checksForTasks() {
        UUID first = taskId;
        UUID a1 = store.create(call("{\"symbol\":\"A1\"}"), NOW).hold().id();
        UUID a2 = store.create(call("{\"symbol\":\"A2\"}"), NOW).hold().id();
        taskId = UUID.randomUUID();
        UUID second = taskId;
        UUID b1 = store.create(call("{\"symbol\":\"B1\"}"), NOW).hold().id();
        taskId = UUID.randomUUID();
        store.create(call("{\"symbol\":\"C1\"}"), NOW); // a request not asked about
        row(a2).setHoldJson(row(a2).getHoldJson().replace("broker_place_order", "broker_cancel_order"));
        when(repository.findTop1000ByWsTenantNameAndOwnerSubAndTaskIdInOrderByCreatedAtDesc(any(), any(), any()))
                .thenAnswer(inv -> rows.values().stream()
                        .filter(r -> r.getWsTenantName().equals(inv.getArgument(0))
                                && r.getOwnerSub().equals(inv.getArgument(1)))
                        .toList()); // returns more than asked: the store keeps only the requests it asked about

        Map<UUID, List<HoldCheck>> found = store.checksForTasks("tenant-a", "sub-1", List.of(first, second));

        assertThat(found).containsOnlyKeys(first, second);
        assertThat(found.get(first)).extracting(c -> c.result())
                .containsExactlyInAnyOrder(HoldCheck.Result.VALID, HoldCheck.Result.EDITED);
        assertThat(found.get(first)).filteredOn(HoldCheck::isValid).extracting(c -> c.hold().id()).containsExactly(a1);
        assertThat(found.get(second)).extracting(c -> c.hold().id()).containsExactly(b1);
        verify(repository).findTop1000ByWsTenantNameAndOwnerSubAndTaskIdInOrderByCreatedAtDesc("tenant-a", "sub-1",
                List.of(first, second));
    }

    @Test
    @DisplayName("step 24: at most 50 cards a request (as the turn view reads), and nothing read for no requests, no "
            + "tenant or no person")
    void checksForTasksBounded() {
        for (int i = 0; i < HoldStore.CARDS_A_TASK + 3; i++) {
            store.create(call("{\"symbol\":\"S" + i + "\"}"), NOW);
        }
        when(repository.findTop1000ByWsTenantNameAndOwnerSubAndTaskIdInOrderByCreatedAtDesc(any(), any(), any()))
                .thenAnswer(inv -> List.copyOf(rows.values()));

        assertThat(store.checksForTasks("tenant-a", "sub-1", List.of(taskId)).get(taskId))
                .hasSize(HoldStore.CARDS_A_TASK);

        org.mockito.Mockito.clearInvocations(repository);
        assertThat(store.checksForTasks("tenant-a", "sub-1", List.of())).isEmpty();
        assertThat(store.checksForTasks("tenant-a", "sub-1", null)).isEmpty();
        assertThat(store.checksForTasks(null, "sub-1", List.of(taskId))).isEmpty();
        assertThat(store.checksForTasks("tenant-a", null, List.of(taskId))).isEmpty();
        verify(repository, never()).findTop1000ByWsTenantNameAndOwnerSubAndTaskIdInOrderByCreatedAtDesc(any(), any(),
                any());
    }

    @Test
    @DisplayName("build order step 89: the change approved on a card is made once: true only when this step recorded "
            + "it; false once made, with nothing to record, or when it can't be recorded")
    void cardValuesUsedOnce() {
        UUID id = UUID.randomUUID();
        when(repository.markCardValuesUsed(eq(id), any())).thenReturn(1, 0);
        assertThat(store.useCardValues(id, NOW)).isTrue();
        assertThat(store.useCardValues(id, NOW)).as("already made").isFalse();
        verify(repository, times(2)).markCardValuesUsed(eq(id),
                eq(java.time.LocalDateTime.ofEpochSecond(NOW.getEpochSecond(), 0, java.time.ZoneOffset.UTC)));

        assertThat(store.useCardValues(null, NOW)).isFalse();
        assertThat(store.useCardValues(id, null)).isFalse();
        when(repository.markCardValuesUsed(eq(id), any())).thenThrow(new IllegalStateException("db down"));
        assertThat(store.useCardValues(id, NOW)).as("can't be recorded: not made").isFalse();
    }

    // ── A NewHold with one field changed (records have no withers) ─────────────────────────────────────────

    private static NewHold with(NewHold h, String field, Object v) {
        return new NewHold(
                f(field, "tenant", v, h.tenant()), f(field, "taskId", v, h.taskId()),
                f(field, "taskS256", v, h.taskS256()), f(field, "ownerSub", v, h.ownerSub()),
                f(field, "ownerIdp", v, h.ownerIdp()), f(field, "kind", v, h.kind()), f(field, "card", v, h.card()),
                f(field, "asks", v, h.asks()), f(field, "askedBy", v, h.askedBy()),
                f(field, "capabilityType", v, h.capabilityType()), f(field, "publicName", v, h.publicName()),
                f(field, "serverName", v, h.serverName()), h.originalName(), h.protocol(),
                f(field, "actorKey", v, h.actorKey()), h.agentId(), h.sessionId(), h.ownCredentials(),
                f(field, "callMac", v, h.callMac()), f(field, "argsJson", v, h.argsJson()),
                f(field, "pdpRequestJson", v, h.pdpRequestJson()), f(field, "flags", v, h.flags()), null, h.retypeArg(),
                f(field, "reason", v, h.reason()), f(field, "correlationId", v, h.correlationId()),
                f(field, "traceIdHint", v, h.traceIdHint()));
    }

    @SuppressWarnings("unchecked")
    private static <T> T f(String field, String name, Object v, T current) {
        return field.equals(name) ? (T) v : current;
    }
}
