package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.report.RunCursor;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.research;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 24, My requests, on a real database: the person's own console messages of the last seven days come
 * back newest first, and nobody else's (another person, tenant or door), nor an older one; each with its verified
 * request, its own cards, its step counts from the real records and the outcome; a request changed in the database
 * leaves its run out; and the person's index exists, so the list reads only their own rows.
 */
@ThrowawayDatabaseTest
class MyRequestsDbTest {

    private static final String IDP = "https://idp.example/realms/r";
    private static final String WORDS = "please research TSLA for me";

    @Autowired
    private MyRequestsService service;
    @Autowired
    private IntentRunRepository runs;
    @Autowired
    private TaskStore tasks;
    @Autowired
    private HoldStore holds;
    @Autowired
    private HoldKeys keys;
    @Autowired
    private IntentProperties properties;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private PackStore packs;

    private final String tenant = "mine-" + UUID.randomUUID().toString().substring(0, 8);
    private final String sub = "sub-" + UUID.randomUUID();
    private final Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);

    private UUID run(String tenantName, String owner, String door, String turn, Duration ago, String mode) {
        UUID id = UUID.randomUUID();
        Timestamp at = Timestamp.valueOf(LocalDateTime.ofInstant(now.minus(ago), ZoneOffset.UTC));
        jdbc.update("INSERT INTO ws_agentic_security.intent_run (id, ws_tenant_name, origin, owner_sub, owner_username, "
                        + "front_door_azp, turn_id, started_at, last_activity_at, mode_at_start) "
                        + "VALUES (?, ?, 'CONSOLE', ?, 'person', ?, ?, ?, ?, ?)",
                id, tenantName, owner, door, turn, at, at, mode);
        return id;
    }

    /**
     * The door reads research requests through the finance config pack (build order steps 45 and 61): its research
     * form and the kind of value it reads are in force, so a request names its companies as that kind shows them.
     * Items that wait for tool labels stay drafts.
     */
    private void doorReadsResearch() {
        String door = properties.getFrontDoorAzp();
        String why = "Approved for the requests list test.";
        assertThat(packs.install(tenant, door, "finance", why, "sub-admin", "Admin A", null))
                .isInstanceOf(PackStore.Done.class);
        Map<UUID, Long> seen = new HashMap<>();
        packs.door(tenant, door).items().forEach(i -> seen.put(i.row().getId(), i.row().getVersion()));
        assertThat(packs.approveAll(tenant, door, seen, why, "sub-admin", "Admin A", null))
                .isInstanceOf(PackStore.Done.class);
        assertThat(packs.forms(tenant, door).parts()).contains("read");
    }

    private TaskRef request(String turn, UUID runId) {
        TaskRef ref = tasks.create(new NewTask(tenant, sub, IDP, properties.getFrontDoorAzp(), "person@example.com",
                "person", turn, WORDS, research("TSLA").build(), "trace-1"), now.minusSeconds(120));
        jdbc.update("UPDATE ws_agentic_security.intent_run SET task_id = ? WHERE id = ?", ref.id(), runId);
        return ref;
    }

    private void card(TaskRef ref) {
        String args = "{\"symbol\":\"QXSECRET\"}";
        String callMac = keys.callId(ref.id(), ("call:" + UUID.randomUUID() + args).getBytes(StandardCharsets.UTF_8));
        holds.create(new NewHold(tenant, ref.id(), ref.s256(), sub, IDP, HoldKind.CALL, HoldCard.SEND,
                List.of("SEND"), List.of(), "TOOL", "mailer_send", "mailer", "send", "MCP", "advisor", null,
                "session-1", false, callMac, args, "{\"action\":\"toolCall\"}",
                new HoldEnvelope.Flags(false, null, false, false, false, "WRITE"), null, null, "send a result",
                "corr-mine", null), now.minusSeconds(60));
    }

    private void record(UUID runId, String type, String decision) {
        jdbc.update("INSERT INTO ws_agentic_security.gateway_audit_log (id, ws_tenant_name, protocol, event_type, "
                        + "module, status, severity, request_id, run_id, pdp_decision, would_decision, timestamp, "
                        + "schema_version) VALUES (?, ?, 'MCP', ?, 'PDP', 'SUCCESS', 'INFO', ?, ?, ?, ?, ?, '1.0')",
                UUID.randomUUID(), tenant, type, "req-" + UUID.randomUUID(), runId, decision, null,
                Timestamp.valueOf(LocalDateTime.now()));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(ApprovalService.Reply r) {
        return (List<Map<String, Object>>) r.body().get("requests");
    }

    @Test
    void onlyThePersonsOwnRecentMessages_newestFirst_withTheirRequestCardsCountsAndOutcome() throws Exception {
        String door = properties.getFrontDoorAzp();
        doorReadsResearch();
        UUID withRequest = run(tenant, sub, door, "turn-read", Duration.ofMinutes(2), "ON");
        TaskRef ref = request("turn-read", withRequest);
        card(ref);
        record(withRequest, "PDP_EVALUATION_REQUESTED", null);
        record(withRequest, "PDP_EVALUATION_REQUESTED", null);
        record(withRequest, "PDP_DECISION_RENDERED", "REQUIRE_APPROVAL");
        UUID off = run(tenant, sub, door, "turn-off", Duration.ofHours(3), "OFF");
        record(off, "PDP_EVALUATION_REQUESTED", null);
        record(off, "PDP_DECISION_RENDERED", "DENY");
        UUID tooMany = run(tenant, sub, door, "turn-busy", Duration.ofDays(6), "ON");
        jdbc.update("UPDATE ws_agentic_security.intent_run SET no_task_cause = 'too-many-messages', "
                + "no_task_mode = 'ON', no_task_at = started_at WHERE id = ?", tooMany);
        run(tenant, "sub-someone-else", door, "turn-x", Duration.ofMinutes(1), "ON");
        run(tenant + "-other", sub, door, "turn-y", Duration.ofMinutes(1), "ON");
        run(tenant, sub, door + "-other", "turn-z", Duration.ofMinutes(1), "ON");
        run(tenant, sub, door, "turn-old", Duration.ofDays(8), "ON");

        ApprovalService.Reply r = service.page(new ApprovalGuard.Person(sub, IDP, tenant, "person", now), null, now);

        assertThat(r.status()).isEqualTo(200);
        List<Map<String, Object>> list = items(r);
        assertThat(list).extracting(m -> m.get("turnId")).containsExactly("turn-read", "turn-off", "turn-busy");
        Map<String, Object> read = list.get(0);
        assertThat((Map<String, Object>) read.get("request")).containsEntry("kind", "read")
                .containsEntry("named", List.of("TSLA")).containsEntry("line", "Research on TSLA") // the pack's words
                .containsEntry("status", "active")
                .containsEntry("nextStep", "answer-waiting");
        assertThat(read.get("cards")).isEqualTo(Map.of("total", 1, "waiting", 1, "status", Map.of("waiting", 1)));
        assertThat(read.get("steps")).isEqualTo(Map.of("checked", 2L, "refused", 0L, "asked", 1L));
        assertThat(read.get("outcome")).isEqualTo("waiting");
        assertThat(list.get(1)).containsEntry("request", null).containsEntry("checks", "off")
                .containsEntry("outcome", "refused");
        assertThat(list.get(2)).containsEntry("noRequest", "too-many-messages").containsEntry("checks", "on")
                .containsEntry("outcome", "none");
        String sent = new ObjectMapper().writeValueAsString(r.body());
        assertThat(sent).doesNotContain(WORDS).doesNotContain("QXSECRET").doesNotContain("person@example.com")
                .doesNotContain(sub).doesNotContain(ref.id().toString()).doesNotContain(withRequest.toString());
    }

    @Test
    void aRequestChangedInTheDatabaseLeavesItsRunOut() {
        String door = properties.getFrontDoorAzp();
        UUID changed = run(tenant, sub, door, "turn-changed", Duration.ofMinutes(5), "ON");
        TaskRef ref = request("turn-changed", changed);
        run(tenant, sub, door, "turn-plain", Duration.ofMinutes(6), "OFF");
        jdbc.update("UPDATE ws_agentic_security.intent_task SET task_json = replace(task_json, 'TSLA', 'MSFT') "
                + "WHERE id = ?", ref.id());

        List<Map<String, Object>> list = items(service.page(
                new ApprovalGuard.Person(sub, IDP, tenant, "person", now), null, now));

        assertThat(list).extracting(m -> m.get("turnId")).containsExactly("turn-plain");
    }

    @Test
    void thePersonsPagesFollowTheCursor_andTheirIndexExists() {
        String door = properties.getFrontDoorAzp();
        for (int i = 0; i < 5; i++) {
            run(tenant, sub, door, "turn-" + i, Duration.ofMinutes(i + 1L), "OFF");
        }
        LocalDateTime from = LocalDateTime.ofInstant(now.minus(Duration.ofDays(7)), ZoneOffset.UTC);
        LocalDateTime end = LocalDateTime.of(9999, 12, 31, 0, 0);

        List<IntentRunEntity> first = runs.findPersonPage(tenant, sub, door, from, end, end, new UUID(-1L, -1L), 2);
        IntentRunEntity last = first.get(1);
        RunCursor.Position at = RunCursor.decode(RunCursor.encode(last.getStartedAt(), last.getId())).orElseThrow();
        List<IntentRunEntity> second = runs.findPersonPage(tenant, sub, door, from, end, at.startedAt(), at.id(), 10);

        assertThat(first).extracting(IntentRunEntity::getTurnId).containsExactly("turn-0", "turn-1");
        assertThat(second).extracting(IntentRunEntity::getTurnId).containsExactly("turn-2", "turn-3", "turn-4");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM pg_indexes WHERE schemaname = 'ws_agentic_security' "
                + "AND tablename = 'intent_run' AND indexname = 'idx_intent_run_owner_started'", Long.class))
                .isEqualTo(1L);
    }
}
