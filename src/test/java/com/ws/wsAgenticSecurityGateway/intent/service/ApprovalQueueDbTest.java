package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The admin's list of cards waiting for people (engine plan, section 19 step 12) on a real database: the waiting card
 * is read from its sealed record with its inputs' names and never their values, other tenants' cards stay out, a
 * record changed in the database is listed with the note and nothing read from it, and the expired, declined and
 * withdrawn counts come out of the real table per day in the admin's zone and per tool.
 */
@ThrowawayDatabaseTest
class ApprovalQueueDbTest {

    private static final String SECRET_SYMBOL = "QXSECRET";
    private static final String ARGS = "{\"quantity\":7777,\"side\":\"buy\",\"symbol\":\"" + SECRET_SYMBOL + "\"}";
    private static final String PDP = "{\"action\":\"toolCall\"}";
    private static final ZoneId KOLKATA = ZoneId.of("Asia/Kolkata");
    private static final String TASK_S256 = CanonicalJson.s256("the admin list's task");

    @Autowired
    private HoldStore store;
    @Autowired
    private HoldKeys keys;
    @Autowired
    private SecretCryptoService crypto;
    @Autowired
    private ApprovalQueueService queue;
    @Autowired
    private GatewayHumanUserRepository people;
    @Autowired
    private GatewayAgentRepository agents;
    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "queue-" + UUID.randomUUID().toString().substring(0, 8);

    private String person(String tenantName) {
        String sub = "sub-" + UUID.randomUUID();
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        people.saveAndFlush(GatewayHumanUserEntity.builder().wsTenantName(tenantName).idpSubject(sub)
                .preferredUsername("dana").fullName("Dana Iyer").firstSeenAt(now).lastSeenAt(now).build());
        return sub;
    }

    private String agent(String tenantName) {
        return agents.saveAndFlush(GatewayAgentEntity.builder().agentName("Advisor Agent " + tenantName)
                .agentVersion("1.0").wsTenantName(tenantName).build()).getId().toString();
    }

    private StoredHold order(String tenantName, String owner, String agentId, Instant at) {
        UUID task = UUID.randomUUID(); // not stored: keyed with the tenant's key, as a stored task's calls are
        String callMac = TestHoldKeys.of(crypto, tenantName).callId(task,
                ("call:" + UUID.randomUUID() + ARGS).getBytes(StandardCharsets.UTF_8));
        NewHold h = new NewHold(tenantName, task, TASK_S256, owner, "https://idp.example/realms/r",
                HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, List.of("CHANGE_NOT_CONFIRMED"), List.of(), "TOOL",
                "broker_place_order", "broker", "place_order", "MCP", "advisor", agentId, "session-1", false,
                callMac, ARGS, PDP, new HoldEnvelope.Flags(false, null, false, false, false, "WRITE"), null, "quantity",
                "order not confirmed", "corr-queue", null);
        return store.create(h, at).hold();
    }

    private StoredHold question(String tenantName, String owner, Instant at) {
        NewHold h = new NewHold(tenantName, UUID.randomUUID(), TASK_S256, owner, "https://idp.example/realms/r",
                HoldKind.BUDGET, HoldCard.BUDGET, List.of(), List.of("intent-call-budget"), "SKILL",
                "news_sentiment", null, null, "A2A", "advisor", null, null, false, null, null, null,
                new HoldEnvelope.Flags(false, null, false, true, false, "READ"), null, null, "needs more lookups",
                "corr-queue", null);
        return store.create(h, at).hold();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> body, String key) {
        return (List<Map<String, Object>>) body.get(key);
    }

    @Test
    void aWaitingCardShowsItsInputNamesFromTheSealedRecord_neverTheirValues_andOnlyForItsTenant() throws Exception {
        Instant now = Instant.now();
        String owner = person(tenant);
        String agentId = agent(tenant);
        StoredHold held = order(tenant, owner, agentId, now.minusSeconds(30));
        String otherTenant = tenant + "-other";
        order(otherTenant, person(otherTenant), agent(otherTenant), now);

        Map<String, Object> body = queue.overview(tenant, KOLKATA, now);

        List<Map<String, Object>> waiting = list(body, "waiting");
        assertThat(waiting).hasSize(1);
        assertThat(body).containsEntry("total", 1L);
        Map<String, Object> card = waiting.get(0);
        assertThat(card).containsEntry("id", held.id().toString()).containsEntry("intact", true)
                .containsEntry("person", "Dana Iyer").containsEntry("account", "dana")
                .containsEntry("agent", "Advisor Agent " + tenant).containsEntry("card", "Change to confirm")
                .containsEntry("inputs", List.of("quantity", "side", "symbol"))
                .containsEntry("waitedSeconds", 30L);
        assertThat((Long) card.get("leftSeconds")).isBetween(500L, 600L);
        String sent = new ObjectMapper().writeValueAsString(body);
        assertThat(sent).doesNotContain(SECRET_SYMBOL).doesNotContain("7777").doesNotContain("\"buy\"");
    }

    @Test
    void aRecordChangedInTheDatabaseIsListedWithTheNote_andNothingReadFromIt() {
        Instant now = Instant.now();
        StoredHold held = order(tenant, person(tenant), agent(tenant), now);
        jdbc.update("UPDATE ws_agentic_security.intent_hold SET public_name = 'broker_cancel_all' WHERE id = ?",
                held.id());

        Map<String, Object> card = list(queue.waiting(tenant, now), "waiting").get(0);

        assertThat(card).containsEntry("intact", false).containsEntry("note", ApprovalQueueService.CHANGED_NOTE)
                .doesNotContainKeys("tool", "inputs", "person", "agent");
    }

    @Test
    void expiredDeclinedAndWithdrawnCardsAreCountedPerDayInTheAdminsZone_andPerTool() {
        Instant now = Instant.now();
        String owner = person(tenant);
        String agentId = agent(tenant);
        // Expired: made 15 minutes ago, so its 10 minutes ran out 5 minutes ago.
        StoredHold expired = order(tenant, owner, agentId, now.minus(15, ChronoUnit.MINUTES));
        assertThat(store.expire(expired.id(), "nobody answered", now)).isTrue();
        // Declined by the person.
        HoldCheck declined = store.verify(order(tenant, owner, agentId, now).id());
        assertThat(store.close(declined, HoldStatus.REJECTED, "declined", now)).isTrue();
        // Withdrawn: its request was stopped.
        assertThat(store.withdraw(order(tenant, owner, agentId, now).id(), "stopped", now)).isTrue();
        // Continued (not counted), and one still waiting (not counted).
        HoldCheck continued = store.verify(question(tenant, owner, now).id());
        assertThat(store.continueWithoutCall(continued, "continued", now)).isTrue();
        order(tenant, owner, agentId, now);

        Map<String, Object> body = queue.overview(tenant, KOLKATA, now);

        @SuppressWarnings("unchecked")
        Map<String, Object> ended = (Map<String, Object>) body.get("ended");
        assertThat(ended.get("totals")).isEqualTo(Map.of("expired", 1L, "declined", 1L, "withdrawn", 1L,
                "total", 3L));
        List<Map<String, Object>> days = list(ended, "days");
        assertThat(days).hasSize(ApprovalQueueService.DAYS);
        assertThat(days.get(days.size() - 1)).containsEntry("day", LocalDate.ofInstant(now, KOLKATA).toString())
                .containsEntry("total", 3L);
        assertThat(list(ended, "tools")).containsExactly(Map.of("tool", "broker_place_order", "expired", 1L,
                "declined", 1L, "withdrawn", 1L, "total", 3L));
        assertThat(list(body, "recent")).extracting(m -> m.get("status"))
                .containsExactlyInAnyOrder("expired", "declined", "withdrawn", "done");
        assertThat(body).containsEntry("recentTotal", 4L);
        assertThat(list(body, "waiting")).hasSize(1);
    }
}
