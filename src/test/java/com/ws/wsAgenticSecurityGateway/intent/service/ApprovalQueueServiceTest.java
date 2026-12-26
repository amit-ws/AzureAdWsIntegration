package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentHoldRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The admin's list of cards waiting for people (engine plan, section 19 step 12): who each waits for, the agent, the
 * tool, the kind of card, how long it waited and when it expires, the names of its inputs and never their values; the
 * cards that ended in the last day; and the cards that ended expired, declined or withdrawn per day and per tool.
 */
class ApprovalQueueServiceTest {

    private static final String TENANT = "acme";
    private static final Instant NOW = Instant.parse("2026-12-14T03:00:00Z");
    private static final String SECRET_SYMBOL = "SECRETSYMBOL-QX";
    private static final long SECRET_QUANTITY = 7777L;

    private final IntentHoldRepository holds = mock(IntentHoldRepository.class);
    private final HoldStore store = mock(HoldStore.class);
    private final GatewayHumanUserRepository people = mock(GatewayHumanUserRepository.class);
    private final GatewayAgentRepository agents = mock(GatewayAgentRepository.class);
    private final ApprovalQueueService queue = new ApprovalQueueService(holds, store, people, agents);

    private final UUID advisorId = UUID.randomUUID();

    @BeforeEach
    void names() {
        GatewayHumanUserEntity alice = new GatewayHumanUserEntity();
        alice.setPreferredUsername("alice");
        alice.setFullName("Alice Rao");
        when(people.findByIdpSubjectAndWsTenantName("sub-alice", TENANT)).thenReturn(Optional.of(alice));
        when(people.findByIdpSubjectAndWsTenantName("sub-gone", TENANT)).thenReturn(Optional.empty());
        GatewayAgentEntity advisor = GatewayAgentEntity.builder().id(advisorId).agentName("advisor-agent")
                .agentVersion("1").wsTenantName(TENANT).build();
        when(agents.findById(advisorId)).thenReturn(Optional.of(advisor));
    }

    // ── Fixtures ─────────────────────────────────────────────────────────────────────────────────────────

    private record Held(IntentHoldEntity row, HoldCheck check) {
    }

    private Held held(HoldKind kind, HoldCard card, HoldStatus status, String owner, String agentId, boolean call,
                      long heldSecondsAgo, long leftSeconds, String statusReason) {
        UUID id = UUID.randomUUID();
        long iat = NOW.getEpochSecond() - heldSecondsAgo;
        long exp = NOW.getEpochSecond() + leftSeconds;
        HoldEnvelope env = new HoldEnvelope(HoldStore.FORMAT_VERSION, id.toString(), TENANT, new HoldEnvelope.Task(UUID.randomUUID().toString(),
                "s"), new HoldEnvelope.Owner(owner, "https://idp"), kind.name(), card.name(), List.of(), List.of(),
                "order not confirmed", new HoldEnvelope.Capability("TOOL", "broker_place_order", "broker",
                "place_order", "MCP"), new HoldEnvelope.Actor("advisor", agentId, "session", false),
                call ? new HoldEnvelope.Call("mac", "argsMac", "pdpMac") : null,
                new HoldEnvelope.Flags(true, "news", false, false, false, "WRITE"), null, null, "corr-" + id, "trace",
                null, iat, exp);
        StoredHold h = new StoredHold(id, kind, card, status, UUID.randomUUID(), call ? "mac" : null,
                "broker_place_order", TENANT, Instant.ofEpochSecond(exp), env, statusReason);
        IntentHoldEntity row = IntentHoldEntity.builder().id(id).wsTenantName(TENANT).status(status.name())
                .expiresAt(LocalDateTime.ofEpochSecond(exp, 0, ZoneOffset.UTC))
                .statusChangedAt(status == HoldStatus.PENDING ? null : LocalDateTime.ofInstant(NOW.minusSeconds(60),
                        ZoneOffset.UTC))
                .build();
        HoldCheck check = new HoldCheck(HoldCheck.Result.VALID, h);
        when(store.check(row)).thenReturn(check);
        return new Held(row, check);
    }

    private Held waitingOrder(String owner) {
        Held o = held(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.PENDING, owner,
                advisorId.toString(), true, 120, 480, null);
        when(store.argsJsonFrom(o.check(), o.row())).thenReturn(Optional.of(
                "{\"side\":\"buy\",\"symbol\":\"" + SECRET_SYMBOL + "\",\"quantity\":" + SECRET_QUANTITY + "}"));
        return o;
    }

    private void waitingRows(Held... cards) {
        List<IntentHoldEntity> rows = new ArrayList<>();
        for (Held c : cards) {
            rows.add(c.row());
        }
        when(holds.findTop200ByWsTenantNameAndStatusAndExpiresAtAfterOrderByExpiresAtAsc(eq(TENANT), eq("PENDING"),
                any())).thenReturn(rows);
        when(holds.countByWsTenantNameAndStatusAndExpiresAtAfter(eq(TENANT), eq("PENDING"), any()))
                .thenReturn((long) rows.size());
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> body, String key) {
        return (List<Map<String, Object>>) body.get(key);
    }

    // ── Waiting ──────────────────────────────────────────────────────────────────────────────────────────

    @Test
    void aWaitingCardSaysWhoItWaitsFor_theAgent_theTool_itsKind_howLongItWaited_andWhenItExpires() {
        waitingRows(waitingOrder("sub-alice"));

        Map<String, Object> body = queue.waiting(TENANT, NOW);

        assertThat(body).containsEntry("total", 1L).containsEntry("shown", 1);
        Map<String, Object> card = list(body, "waiting").get(0);
        assertThat(card).containsEntry("person", "Alice Rao")
                .containsEntry("account", "alice")
                .containsEntry("agent", "advisor-agent")
                .containsEntry("kind", "action")
                .containsEntry("card", "Change to confirm")
                .containsEntry("waitedSeconds", 120L)
                .containsEntry("leftSeconds", 480L)
                .containsEntry("intact", true)
                .containsEntry("heldAt", NOW.minusSeconds(120).toString())
                .containsEntry("expiresAt", NOW.plusSeconds(480).toString());
        assertThat(card.get("tool")).isEqualTo(Map.of("name", "broker_place_order", "service", "broker",
                "action", "place_order"));
        assertThat(card.get("signals")).isEqualTo(List.of("Asked for after reading outside content"));
        // The stored reason is written to the person ("your request..."); an admin reads the card's kind instead.
        assertThat(card).doesNotContainKey("reason");
        assertThat(card.get("ref")).isEqualTo(card.get("id").toString().substring(0, 8));
    }

    @Test
    void anAdminSeesTheNamesOfACardsInputs_neverTheirValues() throws Exception {
        waitingRows(waitingOrder("sub-alice"));

        Map<String, Object> body = queue.waiting(TENANT, NOW);

        assertThat(list(body, "waiting").get(0).get("inputs")).isEqualTo(List.of("quantity", "side", "symbol"));
        String sent = new ObjectMapper().writeValueAsString(body);
        assertThat(sent).doesNotContain(SECRET_SYMBOL).doesNotContain(String.valueOf(SECRET_QUANTITY))
                .doesNotContain("\"buy\"");
    }

    @Test
    void aContinueQuestionHasNoInputs_andIsMarkedAsOne() {
        Held q = held(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.PENDING, "sub-alice", advisorId.toString(),
                false, 10, 50, null);
        waitingRows(q);

        Map<String, Object> card = list(queue.waiting(TENANT, NOW), "waiting").get(0);

        assertThat(card).containsEntry("kind", "continue").containsEntry("inputs", null)
                .containsEntry("card", "More steps needed");
        verify(store, times(0)).argsJsonFrom(any(), any());
    }

    @Test
    void aCardWhoseRecordWasChangedIsListedWithANote_andNothingReadFromIt() {
        Held changed = waitingOrder("sub-alice");
        when(store.check(changed.row())).thenReturn(HoldCheck.of(HoldCheck.Result.EDITED));
        waitingRows(changed);

        Map<String, Object> card = list(queue.waiting(TENANT, NOW), "waiting").get(0);

        assertThat(card).containsEntry("intact", false).containsEntry("note", ApprovalQueueService.CHANGED_NOTE)
                .containsEntry("leftSeconds", 480L)
                .doesNotContainKeys("person", "agent", "tool", "inputs", "card", "reason");
        verify(store, times(0)).argsJsonFrom(any(), any());
    }

    @Test
    void aCardGoneSinceItWasListed_orPastItsExpiry_isLeftOut() {
        Held gone = waitingOrder("sub-alice");
        when(store.check(gone.row())).thenReturn(HoldCheck.of(HoldCheck.Result.NONE));
        Held past = held(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING, "sub-alice", advisorId.toString(), true,
                700, -5, null);
        waitingRows(gone, past);

        Map<String, Object> body = queue.waiting(TENANT, NOW);

        assertThat(list(body, "waiting")).isEmpty();
        assertThat(body).containsEntry("shown", 0);
    }

    @Test
    void theTotalCountsEveryWaitingCard_evenBeyondThoseShown() {
        waitingRows(waitingOrder("sub-alice"));
        when(holds.countByWsTenantNameAndStatusAndExpiresAtAfter(eq(TENANT), eq("PENDING"), any())).thenReturn(431L);

        Map<String, Object> body = queue.waiting(TENANT, NOW);

        assertThat(body).containsEntry("total", 431L).containsEntry("shown", 1);
    }

    @Test
    void aPersonOrAgentNotFound_fallsBackToPlainWords_andEachIsLookedUpOncePerList() {
        Held a = waitingOrder("sub-gone");
        Held b = held(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING, "sub-gone", UUID.randomUUID().toString(),
                true, 5, 85, null);
        Held c = held(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING, "sub-alice", "not-a-uuid", true, 5, 85,
                null);
        waitingRows(a, b, c);

        List<Map<String, Object>> cards = list(queue.waiting(TENANT, NOW), "waiting");

        assertThat(cards).extracting(m -> m.get("person")).containsExactly(ApprovalQueueService.UNKNOWN_PERSON,
                ApprovalQueueService.UNKNOWN_PERSON, "Alice Rao");
        assertThat(cards).extracting(m -> m.get("account")).containsExactly(null, null, "alice");
        assertThat(cards).extracting(m -> m.get("agent")).containsExactly("advisor-agent", "advisor", "advisor");
        verify(people, times(1)).findByIdpSubjectAndWsTenantName("sub-gone", TENANT);
    }

    // ── Recent ───────────────────────────────────────────────────────────────────────────────────────────

    @Test
    void theCardsThatEndedInTheLastDaySayWhatHappened_inAnAdminsWords() {
        Held declined = held(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.REJECTED, "sub-alice",
                advisorId.toString(), true, 300, -60, null);
        Held stopped = held(HoldKind.CALL, HoldCard.SEND, HoldStatus.CANCELLED, "sub-alice", advisorId.toString(),
                true, 300, 60, "stopped by the person");
        Held off = held(HoldKind.CALL, HoldCard.SEND, HoldStatus.CANCELLED, "sub-alice", advisorId.toString(), true,
                300, 60, StoredHold.WITHDRAWN_INTENT_OFF);
        Held expired = held(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.EXPIRED, "sub-alice", advisorId.toString(),
                false, 700, -100, null);
        Held continued = held(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.DONE, "sub-alice", advisorId.toString(),
                false, 100, 20, null);
        when(holds.findTop50ByWsTenantNameAndStatusChangedAtAfterOrderByStatusChangedAtDesc(eq(TENANT), any()))
                .thenReturn(List.of(declined.row(), stopped.row(), off.row(), expired.row(), continued.row()));
        waitingRows();

        List<Map<String, Object>> recent = list(queue.overview(TENANT, ZoneOffset.UTC, NOW), "recent");

        assertThat(recent).extracting(m -> m.get("status"))
                .containsExactly("declined", "withdrawn", "withdrawn", "expired", "done");
        assertThat(recent).extracting(m -> m.get("message")).containsExactly(
                "The person declined it.",
                "Withdrawn: the request was stopped while it waited.",
                "Withdrawn: its request took a step while task checks were off.",
                "Nobody answered in time.",
                "The person continued the request.");
        assertThat(recent.get(0)).containsEntry("person", "Alice Rao").containsEntry("agent", "advisor-agent")
                .containsEntry("changedAt", NOW.minusSeconds(60).toString()).doesNotContainKey("inputs");
        assertThat(recent).allSatisfy(m -> assertThat(m).doesNotContainKey("withdrawnBy"));
    }

    @Test
    void aCardClosedForAnotherOneSaysThePersonMeantIt() {
        Held other = held(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.REJECTED, "sub-alice",
                advisorId.toString(), true, 300, 60, StoredHold.pickedOther(1));
        when(holds.findTop50ByWsTenantNameAndStatusChangedAtAfterOrderByStatusChangedAtDesc(eq(TENANT), any()))
                .thenReturn(List.of(other.row()));
        waitingRows();
        assertThat(list(queue.overview(TENANT, ZoneOffset.UTC, NOW), "recent")).singleElement().satisfies(m ->
                assertThat(m).containsEntry("status", "declined").containsEntry("message",
                        "The person meant a different one than this used, so it didn't run."));
    }

    @Test
    void aCardThePersonsNewerMessageClosedOrReplacedSaysSo() {
        Held closed = held(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.CANCELLED, "sub-alice", advisorId.toString(),
                false, 300, 60, StoredHold.WITHDRAWN_NO_LONGER_NEEDED);
        Held replaced = held(HoldKind.CALL, HoldCard.SEND, HoldStatus.CANCELLED, "sub-alice", advisorId.toString(),
                true, 300, 60, StoredHold.WITHDRAWN_REPLACED);
        Held byAdmin = held(HoldKind.CALL, HoldCard.SEND, HoldStatus.CANCELLED, "sub-alice", advisorId.toString(),
                true, 300, 60, StoredHold.WITHDRAWN_BY_ADMIN);
        when(holds.findTop50ByWsTenantNameAndStatusChangedAtAfterOrderByStatusChangedAtDesc(eq(TENANT), any()))
                .thenReturn(List.of(closed.row(), replaced.row(), byAdmin.row()));
        waitingRows();

        List<Map<String, Object>> recent = list(queue.overview(TENANT, ZoneOffset.UTC, NOW), "recent");

        assertThat(recent).extracting(m -> m.get("status")).containsOnly("withdrawn");
        assertThat(recent).extracting(m -> m.get("withdrawnBy")).containsExactly("newer-message", "replaced", "admin");
        assertThat(recent).extracting(m -> m.get("message")).containsExactly(
                "Closed: no longer needed after the person's newer message.",
                "Replaced by the person's newer request for the same action.",
                "Withdrawn by an administrator.");
    }

    @Test
    void aPlanWaitsAndEndsInItsOwnWords_neverWithWhatThePersonFilledIn() {
        Held waits = held(HoldKind.PLAN, HoldCard.PLAN, HoldStatus.PENDING, "sub-alice", advisorId.toString(), false, 60,
                540, null);
        waitingRows(waits);
        Map<String, Object> card = list(queue.waiting(TENANT, NOW), "waiting").get(0);
        assertThat(card).containsEntry("kind", "plan").containsEntry("card", "Plan to confirm")
                .containsEntry("person", "Alice Rao").containsEntry("inputs", null).doesNotContainKey("plan");

        List<IntentHoldEntity> ended = new ArrayList<>();
        for (HoldStatus s : List.of(HoldStatus.APPROVED, HoldStatus.DONE, HoldStatus.REJECTED, HoldStatus.EXPIRED,
                HoldStatus.CANCELLED)) {
            ended.add(held(HoldKind.PLAN, HoldCard.PLAN, s, "sub-alice", advisorId.toString(), false, 300,
                    s == HoldStatus.EXPIRED ? -1 : 60, s == HoldStatus.CANCELLED
                            ? StoredHold.WITHDRAWN_NO_LONGER_NEEDED : null).row());
        }
        when(holds.findTop50ByWsTenantNameAndStatusChangedAtAfterOrderByStatusChangedAtDesc(eq(TENANT), any()))
                .thenReturn(ended);
        List<Map<String, Object>> recent = list(queue.overview(TENANT, ZoneOffset.UTC, NOW), "recent");
        assertThat(recent).extracting(m -> m.get("status"))
                .containsExactly("confirmed", "confirmed", "declined", "expired", "withdrawn");
        assertThat(recent).extracting(m -> m.get("message")).containsExactly(
                "The person confirmed the plan. Nothing has run yet.",
                "The person confirmed the plan, and the request went on with it.",
                "The person chose not to go ahead with the plan.", "Nobody answered in time.",
                "Closed: no longer needed after the person's newer message.");
        verify(store, never()).planState(any(), any(), any());
    }

    @Test
    void recentTotalCountsBeyondTheNewestFifty() {
        Held expired = held(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.EXPIRED, "sub-alice",
                advisorId.toString(), true, 700, -100, null);
        when(holds.findTop50ByWsTenantNameAndStatusChangedAtAfterOrderByStatusChangedAtDesc(eq(TENANT), any()))
                .thenReturn(List.of(expired.row()));
        when(holds.countByWsTenantNameAndStatusChangedAtAfter(TENANT,
                LocalDateTime.ofInstant(NOW.minus(ApprovalQueueService.RECENT_WINDOW), ZoneOffset.UTC)))
                .thenReturn(55L);
        waitingRows();

        Map<String, Object> body = queue.overview(TENANT, ZoneOffset.UTC, NOW);

        // One shown, 55 in the day: the admin is told the list isn't all of it.
        assertThat(list(body, "recent")).hasSize(1);
        assertThat(body).containsEntry("recentTotal", 55L);
    }

    // ── Ended per day and per tool ───────────────────────────────────────────────────────────────────────

    private static Object[] slot(Instant at, String status, long n) {
        return new Object[]{at.getEpochSecond() / ApprovalQueueService.SLOT_SECONDS, status, n};
    }

    @Test
    void endedCardsAreCountedPerDayInTheAdminsZone_withEveryDayListed() {
        ZoneId kolkata = ZoneId.of("Asia/Kolkata");
        Instant now = Instant.parse("2026-12-14T10:00:00Z"); // 15:30 in Kolkata
        when(holds.endedPerSlot(eq(TENANT), any())).thenReturn(List.of(
                slot(Instant.parse("2026-12-13T18:15:00Z"), "EXPIRED", 2),   // 23:45 on the 13th in Kolkata
                slot(Instant.parse("2026-12-13T18:30:00Z"), "EXPIRED", 3),   // 00:00 on the 14th in Kolkata
                slot(Instant.parse("2026-12-14T09:00:00Z"), "REJECTED", 1),
                slot(Instant.parse("2026-12-14T09:45:00Z"), "CANCELLED", 4),
                slot(Instant.parse("2026-12-14T09:45:00Z"), "DONE", 9)));
        waitingRows();

        @SuppressWarnings("unchecked")
        Map<String, Object> ended = (Map<String, Object>) queue.overview(TENANT, kolkata, now).get("ended");

        assertThat(ended).containsEntry("zone", "Asia/Kolkata").containsEntry("from", "2026-12-01");
        List<Map<String, Object>> days = list(ended, "days");
        assertThat(days).hasSize(ApprovalQueueService.DAYS);
        assertThat(days.get(12)).containsEntry("day", "2026-12-13").containsEntry("expired", 2L)
                .containsEntry("total", 2L);
        assertThat(days.get(13)).containsEntry("day", "2026-12-14").containsEntry("expired", 3L)
                .containsEntry("declined", 1L).containsEntry("withdrawn", 4L).containsEntry("total", 8L);
        assertThat(ended.get("totals")).isEqualTo(Map.of("expired", 5L, "declined", 1L, "withdrawn", 4L,
                "total", 10L));
    }

    @Test
    void theCountingWindowStartsAtTheAdminsMidnight_thirteenDaysBack() {
        ZoneId kolkata = ZoneId.of("Asia/Kolkata");
        Instant now = Instant.parse("2026-12-14T10:00:00Z");
        when(holds.endedPerSlot(anyString(), any())).thenReturn(List.of());
        when(holds.endedPerTool(anyString(), any())).thenReturn(List.of());
        waitingRows();

        queue.overview(TENANT, kolkata, now);

        LocalDateTime since = LocalDateTime.of(2026, 11, 30, 18, 30); // 00:00 on 1 Dec in Kolkata, in UTC
        verify(holds).endedPerSlot(TENANT, since);
        verify(holds).endedPerTool(TENANT, since);
    }

    @Test
    void theToolsWhoseCardsEndMostAreListedFirst_atMostTen() {
        List<Object[]> rows = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            rows.add(new Object[]{"tool_" + (char) ('a' + i), "EXPIRED", (long) i});
        }
        rows.add(new Object[]{"tool_l", "REJECTED", 5L});
        rows.add(new Object[]{"tool_z", "DONE", 50L});
        when(holds.endedPerTool(eq(TENANT), any())).thenReturn(rows);
        when(holds.endedPerSlot(eq(TENANT), any())).thenReturn(List.of());
        waitingRows();

        @SuppressWarnings("unchecked")
        Map<String, Object> ended = (Map<String, Object>) queue.overview(TENANT, ZoneOffset.UTC, NOW).get("ended");
        List<Map<String, Object>> tools = list(ended, "tools");

        assertThat(tools).hasSize(ApprovalQueueService.MAX_TOOLS);
        assertThat(tools.get(0)).containsEntry("tool", "tool_l").containsEntry("expired", 11L)
                .containsEntry("declined", 5L).containsEntry("total", 16L);
        assertThat(tools).extracting(m -> m.get("tool")).doesNotContain("tool_z", "tool_a", "tool_b");
    }

    @Test
    void aPersonIsNamedByFullName_elseGivenAndFamilyName_elseTheirAccount() {
        GatewayHumanUserEntity p = new GatewayHumanUserEntity();
        assertThat(ApprovalQueueService.personOf(p)).isEqualTo(ApprovalQueueService.Person.UNKNOWN);
        p.setEmail("bo@example.com");
        assertThat(ApprovalQueueService.personOf(p)).isEqualTo(new ApprovalQueueService.Person("bo@example.com",
                "bo@example.com"));
        p.setPreferredUsername("bo");
        assertThat(ApprovalQueueService.personOf(p)).isEqualTo(new ApprovalQueueService.Person("bo", "bo"));
        p.setFamilyName("Chen");
        assertThat(ApprovalQueueService.personOf(p)).isEqualTo(new ApprovalQueueService.Person("Chen", "bo"));
        p.setGivenName("Bo");
        assertThat(ApprovalQueueService.personOf(p)).isEqualTo(new ApprovalQueueService.Person("Bo Chen", "bo"));
        p.setFullName("  Bo Chen-Wu ");
        assertThat(ApprovalQueueService.personOf(p)).isEqualTo(new ApprovalQueueService.Person("Bo Chen-Wu", "bo"));
    }

    @Test
    void everyKindOfCardHasAnAdminLabel() {
        for (HoldCard c : HoldCard.values()) {
            assertThat(ApprovalQueueService.cardLabel(c)).isNotBlank().doesNotContain("your", "you ");
        }
    }

    @Test
    void onlyExpiredDeclinedAndWithdrawnAreCounted() {
        assertThat(ApprovalQueueService.column("EXPIRED")).isEqualTo(0);
        assertThat(ApprovalQueueService.column("REJECTED")).isEqualTo(1);
        assertThat(ApprovalQueueService.column("CANCELLED")).isEqualTo(2);
        assertThat(ApprovalQueueService.column("DONE")).isEqualTo(-1);
        assertThat(ApprovalQueueService.column(null)).isEqualTo(-1);
    }
}
