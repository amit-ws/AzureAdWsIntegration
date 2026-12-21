package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.report.RunCursor;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.EMAIL;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.FRONT_DOOR;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.IDP;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.STOPPED;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.SUB;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.TENANT;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.envelope;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.research;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Build order step 24, My requests: the person's own requests of the last seven days, newest first, each with the
 * request as every screen words it, where it stands, its step counts, its cards and the outcome. Only the person's own,
 * Watch only reads as Off, and never a value, an address, the person's words or an internal id.
 */
class MyRequestsServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");
    private static final long IAT = NOW.getEpochSecond() - 600;
    private static final long OPEN_EXP = IAT + 900; // still open at NOW
    private static final long ENDED_EXP = IAT + 300; // ran out before NOW
    private static final String WORDS = "research tesla for me please";

    private final IntentProperties props = new IntentProperties();
    private final IntentRunRepository runs = mock(IntentRunRepository.class);
    private final TaskStore tasks = mock(TaskStore.class);
    private final HoldStore holds = mock(HoldStore.class);
    private final GatewayAuditLogRepository records = mock(GatewayAuditLogRepository.class);
    private final ApprovalGuard.Person person = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", NOW);
    private final List<IntentRunEntity> page = new ArrayList<>();
    private final Map<String, StoredTask> own = new HashMap<>();
    private final List<Object[]> counts = new ArrayList<>();
    private final Map<UUID, List<HoldCheck>> cards = new HashMap<>();
    private MyRequestsService service;

    @BeforeEach
    void setUp() {
        TaskStateRegistry registry = new TaskStateRegistry(props);
        IntentFactsService facts = new IntentFactsService(props, tasks, registry, mock(ToolLabelCatalog.class));
        facts.setKinds(TestKinds.financeEverywhere());
        service = new MyRequestsService(runs, tasks, holds, records,
                new TaskViewService(tasks, registry, holds, facts, props), props);
        when(runs.findPersonPageAtDoors(any(), any(), any(), any(), any(), any(), any(), anyInt()))
                .thenAnswer(i -> List.copyOf(page));
        when(tasks.findOwnTurns(any(), any(), any(), any(), any())).thenAnswer(i -> Map.copyOf(own));
        when(records.countRunSteps(any(), any())).thenAnswer(i -> List.copyOf(counts));
        when(holds.checksForTasks(any(), any(), any())).thenAnswer(i -> Map.copyOf(cards));
    }

    // ── Fixtures ─────────────────────────────────────────────────────────────────────────────────────────

    private IntentRunEntity run(String turn, int minutesAgo, String mode, UUID taskId) {
        LocalDateTime at = LocalDateTime.ofInstant(NOW.minus(Duration.ofMinutes(minutesAgo)), ZoneOffset.UTC);
        IntentRunEntity r = IntentRunEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).origin("CONSOLE")
                .ownerSub(SUB).ownerUsername("person").frontDoorAzp(FRONT_DOOR).turnId(turn).startedAt(at)
                .lastActivityAt(at).modeAtStart(mode).taskId(taskId).build();
        page.add(r);
        return r;
    }

    private StoredTask task(String turn, TaskSpec spec, String status, String stopCode, boolean watchOnly, long exp) {
        UUID id = UUID.randomUUID();
        TaskEnvelope env = envelope(id, spec).turn(turn).words(WORDS).times(IAT, exp).build();
        StoredTask t = new StoredTask(id, env, status, "trace-1", stopCode, watchOnly);
        own.put(turn, t);
        return t;
    }

    private StoredTask openTask(String turn) {
        return task(turn, research("TSLA").build(), TaskStore.ACTIVE, null, false, OPEN_EXP);
    }

    private void steps(IntentRunEntity r, long checked, long refused, long asked, long wouldStop, long wouldAsk) {
        counts.add(new Object[]{r.getId().toString(), checked, refused, asked, wouldStop, wouldAsk});
    }

    private HoldCheck card(StoredTask t, HoldStatus status, String ownerSub, String tenant, UUID forTask) {
        UUID id = UUID.randomUUID();
        long exp = NOW.getEpochSecond() + 600;
        HoldEnvelope env = new HoldEnvelope(HoldStore.FORMAT_VERSION, id.toString(), tenant, new HoldEnvelope.Task(forTask.toString(), "s"),
                new HoldEnvelope.Owner(ownerSub, IDP), HoldKind.CALL.name(), HoldCard.SEND.name(), List.of(),
                List.of(), null, new HoldEnvelope.Capability("TOOL", "mailer_send", "mailer", "send", "MCP"),
                new HoldEnvelope.Actor("k", null, "session", false), new HoldEnvelope.Call("mac", "argsMac", "pdpMac"),
                new HoldEnvelope.Flags(false, null, false, false, false, "WRITE"), null, null, "corr", "trace", null, IAT, exp);
        StoredHold h = new StoredHold(id, HoldKind.CALL, HoldCard.SEND, status, forTask, "mac", "mailer_send", tenant,
                Instant.ofEpochSecond(exp), env);
        HoldCheck check = new HoldCheck(HoldCheck.Result.VALID, h);
        cards.computeIfAbsent(t.id(), k -> new ArrayList<>()).add(check);
        return check;
    }

    private ApprovalService.Reply reply(String before) {
        return service.page(person, before, NOW);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(ApprovalService.Reply r) {
        return (List<Map<String, Object>>) r.body().get("requests");
    }

    private Map<String, Object> only() {
        List<Map<String, Object>> list = items(reply(null));
        assertThat(list).hasSize(1);
        return list.get(0);
    }

    // ── The list ─────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("doors (step 44): an app shows the person's requests through the doors it serves, each checked as "
            + "the person's own at the door it came through; an app that serves no door reads nothing")
    void doorsShownHere() {
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.shownAt(TENANT, FRONT_DOOR)).thenReturn(List.of(FRONT_DOOR, "support-portal"));
        service.setDoorRegistry(doors);
        IntentRunEntity console = run("turn-a", 2, "ON", null);
        IntentRunEntity portal = run("turn-b", 3, "WATCH", null);
        portal.setFrontDoorAzp("support-portal");
        openTask("turn-a");
        openTask("turn-b");

        assertThat(items(reply(null))).extracting(i -> i.get("turnId")).containsExactly("turn-a", "turn-b");
        verify(runs).findPersonPageAtDoors(eq(TENANT), eq(SUB), eq(List.of(FRONT_DOOR, "support-portal")), any(),
                any(), any(), any(), anyInt());
        verify(tasks).findOwnTurns(TENANT, SUB, IDP, FRONT_DOOR, List.of("turn-a"));
        verify(tasks).findOwnTurns(TENANT, SUB, IDP, "support-portal", List.of("turn-b"));

        // an app that serves no door
        ApprovalGuard.Person elsewhere = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", null, "advisor");
        when(doors.shownAt(TENANT, "advisor")).thenReturn(List.of());
        assertThat((List<?>) service.page(elsewhere, null, NOW).body().get("requests")).isEmpty();
        verify(runs, times(1)).findPersonPageAtDoors(any(), any(), any(), any(), any(), any(), any(), anyInt());
    }

    @Test
    @DisplayName("step 71: a turn that finished an earlier message's answer shows the request it finished, verified as "
            + "the person's own, with that message's turn; one whose request can't be verified is left out")
    void finishingTurnShowsItsRequest() {
        // The page comes newest first, as the store gives it.
        StoredTask original = openTask("turn-first");
        UUID other = UUID.randomUUID();
        IntentRunEntity notOwn = run("turn-other", 0, "ON", null);
        notOwn.setFinishTaskId(other);
        when(tasks.findInTenant(TENANT, other)).thenReturn(Optional.empty());
        IntentRunEntity finishing = run("turn-finish", 1, "ON", null);
        finishing.setFinishTaskId(original.id());
        steps(finishing, 2, 0, 0, 0, 0);
        when(tasks.findInTenant(TENANT, original.id())).thenReturn(Optional.of(original));
        run("turn-first", 6, "ON", original.id());

        List<Map<String, Object>> list = items(reply(null));

        assertThat(list).extracting(m -> m.get("turnId")).containsExactly("turn-finish", "turn-first");
        Map<String, Object> f = list.get(0);
        assertThat(f.get("finishes")).isEqualTo("turn-first");
        assertThat(map(f.get("request"))).containsEntry("line", "Information on TSLA").containsEntry("status", "active");
        assertThat(f.get("checks")).isEqualTo("on");
        assertThat(f.get("noRequest")).isNull();
        assertThat(f.get("steps")).isEqualTo(Map.of("checked", 2L, "refused", 0L, "asked", 0L));
        assertThat(list.get(1).get("finishes")).isNull();
        verify(tasks).findOwnTurns(TENANT, SUB, IDP, FRONT_DOOR, List.of("turn-other", "turn-finish", "turn-first"));
    }

    @Test
    @DisplayName("the person's own requests, newest first: the request as every screen words it, where it stands, its "
            + "step counts, its cards and the outcome; read for this person, through the console's door, for 7 days")
    void listsOwnRequests() {
        IntentRunEntity newer = run("turn-new", 2, "ON", null);
        IntentRunEntity older = run("turn-old", 30, "OFF", null);
        openTask("turn-new");
        steps(newer, 4, 0, 0, 0, 0);
        steps(older, 3, 1, 0, 0, 0);

        ApprovalService.Reply r = reply(null);

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsOnlyKeys("requests", "next", "days");
        assertThat(r.body().get("days")).isEqualTo(7);
        assertThat(r.body().get("next")).isNull();
        List<Map<String, Object>> list = items(r);
        assertThat(list).extracting(m -> m.get("turnId")).containsExactly("turn-new", "turn-old");
        Map<String, Object> first = list.get(0);
        assertThat(first).containsOnlyKeys("turnId", "at", "finishes", "request", "checks", "noRequest", "steps",
                "cards", "outcome");
        assertThat(first.get("finishes")).isNull();
        assertThat(first.get("at")).isEqualTo(NOW.minus(Duration.ofMinutes(2)).toString());
        Map<String, Object> request = map(first.get("request"));
        assertThat(request).containsEntry("kind", "read").containsEntry("named", List.of("TSLA"))
                .containsEntry("line", "Information on TSLA")
                .containsEntry("status", "active").containsEntry("stopCause", null)
                .containsEntry("nextStep", null);
        assertThat(first.get("checks")).isEqualTo("on");
        assertThat(first.get("steps")).isEqualTo(Map.of("checked", 4L, "refused", 0L, "asked", 0L));
        assertThat(map(first.get("cards"))).containsEntry("total", 0).containsEntry("waiting", 0);
        assertThat(first.get("outcome")).isEqualTo("allowed");

        Map<String, Object> second = list.get(1);
        assertThat(second.get("request")).isNull();
        assertThat(second.get("checks")).isEqualTo("off");
        assertThat(second.get("cards")).isNull();
        assertThat(second.get("outcome")).isEqualTo("refused");

        ArgumentCaptor<LocalDateTime> from = ArgumentCaptor.forClass(LocalDateTime.class);
        verify(runs).findPersonPageAtDoors(eq(TENANT), eq(SUB), eq(List.of(FRONT_DOOR)), from.capture(), any(), any(),
                any(), eq(MyRequestsService.PAGE_SIZE + 1));
        assertThat(from.getValue()).isEqualTo(LocalDateTime.ofInstant(NOW.minus(Duration.ofDays(7)), ZoneOffset.UTC));
        verify(tasks).findOwnTurns(TENANT, SUB, IDP, FRONT_DOOR, List.of("turn-new", "turn-old"));
    }

    @Test
    @DisplayName("build order step 48: a step a door refused for who was asking was checked there and refused, as the "
            + "person's step list shows it, so the request reads 'refused', not 'allowed'")
    void doorRefusalsCountAsRefusedSteps() {
        IntentRunEntity r = run("turn-revoked", 1, "ON", null);
        openTask("turn-revoked");
        counts.add(new Object[]{r.getId().toString(), 1L, 0L, 0L, 0L, 0L, 1L});

        Map<String, Object> item = items(reply(null)).get(0);

        assertThat(item.get("steps")).isEqualTo(Map.of("checked", 2L, "refused", 1L, "asked", 0L));
        assertThat(item.get("outcome")).isEqualTo("refused");
    }

    @Test
    @DisplayName("a run whose request can't be verified as the person's (missing, another task, changed bytes) is left "
            + "out, never shown as unread")
    void unverifiableRequestLeftOut() {
        run("turn-gone", 1, "ON", UUID.randomUUID()); // its request isn't among the person's verified ones
        IntentRunEntity other = run("turn-other", 2, "ON", UUID.randomUUID());
        openTask("turn-other"); // a verified request, but not the one the run names
        IntentRunEntity fine = run("turn-fine", 3, "ON", null);
        StoredTask t = openTask("turn-fine");
        fine.setTaskId(t.id());

        assertThat(items(reply(null))).extracting(m -> m.get("turnId")).containsExactly("turn-fine");
        assertThat(other.getTaskId()).isNotEqualTo(own.get("turn-other").id());
    }

    @Test
    @DisplayName("Watch only reads as Off: no request, checks off, no cards read, and never the would-be decisions")
    void watchOnlyReadsAsOff() {
        IntentRunEntity r = run("turn-watch", 5, "WATCH", null);
        task("turn-watch", research("TSLA").build(), TaskStore.ACTIVE, null, true, OPEN_EXP);
        steps(r, 6, 0, 0, 2, 1);

        Map<String, Object> item = only();

        assertThat(item.get("request")).isNull();
        assertThat(item.get("checks")).isEqualTo("off");
        assertThat(item.get("noRequest")).isNull();
        assertThat(item.get("cards")).isNull();
        assertThat(item.get("steps")).isEqualTo(Map.of("checked", 6L, "refused", 0L, "asked", 0L));
        assertThat(item.get("outcome")).isEqualTo("allowed");
        verify(holds, never()).checksForTasks(any(), any(), any());
    }

    @Test
    @DisplayName("an On message that got no request says why; a cause noted outside On, or one the person's screens "
            + "don't know, isn't shown")
    void noRequestCauses() {
        IntentRunEntity tooMany = run("turn-1", 1, "ON", null);
        tooMany.setNoTaskCause("too-many-messages");
        tooMany.setNoTaskMode("ON");
        IntentRunEntity offCause = run("turn-2", 2, "OFF", null);
        offCause.setNoTaskCause("checks-off");
        offCause.setNoTaskMode("ON"); // an On step noted it: the checks were on for that step
        IntentRunEntity watchNoted = run("turn-3", 3, "WATCH", null);
        watchNoted.setNoTaskCause("not-saved");
        watchNoted.setNoTaskMode("WATCH");
        IntentRunEntity unknown = run("turn-4", 4, "ON", null);
        unknown.setNoTaskCause("made-up");
        unknown.setNoTaskMode("ON");
        run("turn-5", 5, "ON", null);
        run("turn-6", 6, "OFF", null);

        List<Map<String, Object>> list = items(reply(null));

        assertThat(list).extracting(m -> m.get("noRequest"))
                .containsExactly("too-many-messages", "checks-off", null, null, null, null);
        assertThat(list).extracting(m -> m.get("checks")).containsExactly("on", "on", "off", "on", "on", "off");
        assertThat(list).extracting(m -> m.get("request")).containsOnlyNulls();
        assertThat(list).extracting(m -> m.get("outcome")).containsOnly("none");
    }

    @Test
    @DisplayName("a stopped request says why, with the limit as the gateway runs it; one whose time ran out says so")
    void stoppedAndEnded() {
        IntentRunEntity stopped = run("turn-stopped", 1, "ON", null);
        task("turn-stopped", research("TSLA").build(), STOPPED, TaskStore.STOP_LOOP, false, OPEN_EXP);
        steps(stopped, 7, 0, 0, 0, 0);
        IntentRunEntity ended = run("turn-ended", 20, "ON", null);
        task("turn-ended", research("MSFT").build(), TaskStore.ACTIVE, null, false, ENDED_EXP);
        steps(ended, 2, 1, 0, 0, 0);

        List<Map<String, Object>> list = items(reply(null));

        Map<String, Object> s = map(list.get(0).get("request"));
        assertThat(s).containsEntry("status", "stopped").containsEntry("stopCause", "repeat-limit")
                .containsEntry("stopLimit", 5).containsEntry("nextStep", "send-again");
        assertThat(list.get(0).get("outcome")).isEqualTo("stopped");
        Map<String, Object> e = map(list.get(1).get("request"));
        assertThat(e).containsEntry("status", "ended").containsEntry("stopCause", "time")
                .containsEntry("stopLimit", null).containsEntry("nextStep", "send-again");
        assertThat(list.get(1).get("outcome")).isEqualTo("refused");
    }

    @Test
    @DisplayName("step 72: a request the person's newer message ended reads as ended by it, during its time or after; "
            + "the newer message is already the next step")
    void endedByNewerMessage() {
        IntentRunEntity during = run("turn-during", 1, "ON", null);
        task("turn-during", research("TSLA").build(), "SUPERSEDED", TaskStore.END_NEWER_MESSAGE, false, OPEN_EXP);
        steps(during, 2, 0, 0, 0, 0);
        IntentRunEntity after = run("turn-after", 20, "ON", null);
        task("turn-after", research("MSFT").build(), "SUPERSEDED", TaskStore.END_NEWER_MESSAGE, false, ENDED_EXP);
        steps(after, 2, 0, 0, 0, 0);

        for (Map<String, Object> item : items(reply(null))) {
            assertThat(map(item.get("request"))).containsEntry("status", "ended")
                    .containsEntry("stopCause", "newer-message").containsEntry("stopLimit", null)
                    .containsEntry("nextStep", null);
        }
    }

    @Test
    @DisplayName("cards: only the person's own cards of that request, counted by where each stands; one waiting makes "
            + "the outcome 'waiting' and the next step answering it")
    void cardsOwnOnly() {
        IntentRunEntity r = run("turn-cards", 1, "ON", null);
        StoredTask t = task("turn-cards", order("TSLA", "BUY", "10").build(), TaskStore.ACTIVE, null, false, OPEN_EXP);
        steps(r, 3, 0, 2, 0, 0);
        card(t, HoldStatus.PENDING, SUB, TENANT, t.id());
        card(t, HoldStatus.DONE, SUB, TENANT, t.id());
        card(t, HoldStatus.PENDING, "someone-else", TENANT, t.id());
        card(t, HoldStatus.PENDING, SUB, "another-tenant", t.id());
        card(t, HoldStatus.PENDING, SUB, TENANT, UUID.randomUUID()); // sealed for another request
        cards.get(t.id()).add(HoldCheck.of(HoldCheck.Result.EDITED));

        Map<String, Object> item = only();

        assertThat(item.get("cards")).isEqualTo(Map.of("total", 2, "waiting", 1,
                "status", Map.of("done", 1, "waiting", 1)));
        assertThat(item.get("outcome")).isEqualTo("waiting");
        assertThat(map(item.get("request"))).containsEntry("nextStep", "answer-waiting");
        verify(holds).checksForTasks(TENANT, SUB, List.of(t.id()));
    }

    @ParameterizedTest(name = "{0}, {1} waiting, {2} checked, {3} refused, {4} asked: {5}")
    @CsvSource({
            "stopped, 1, 5, 2, 1, stopped",
            "active, 1, 5, 2, 1, waiting",
            "ended, 0, 5, 2, 1, refused",
            "active, 0, 5, 0, 1, asked",
            "ended, 0, 5, 0, 0, allowed",
            "active, 0, 0, 0, 0, none",
            ", 0, 3, 0, 0, allowed",
    })
    @DisplayName("the outcome in one word: stopped, then waiting, then refused, then asked, then allowed, else none")
    void outcomeOrder(String status, int waiting, long checked, long refused, long asked, String outcome) {
        assertThat(MyRequestsService.outcome(status, waiting, checked, refused, asked)).isEqualTo(outcome);
    }

    // ── Pages ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("20 a page: one more found means a next page, which starts strictly after the last one shown")
    void paging() {
        for (int i = 0; i <= MyRequestsService.PAGE_SIZE; i++) {
            run("turn-" + i, i + 1, "OFF", null);
        }

        ApprovalService.Reply first = reply(null);

        assertThat(items(first)).hasSize(MyRequestsService.PAGE_SIZE);
        IntentRunEntity last = page.get(MyRequestsService.PAGE_SIZE - 1);
        String next = (String) first.body().get("next");
        assertThat(next).isEqualTo(RunCursor.encode(last.getStartedAt(), last.getId()));

        page.subList(0, MyRequestsService.PAGE_SIZE).clear();
        ApprovalService.Reply second = reply(next);
        assertThat(items(second)).hasSize(1);
        assertThat(second.body().get("next")).isNull();
        verify(runs).findPersonPageAtDoors(eq(TENANT), eq(SUB), eq(List.of(FRONT_DOOR)), any(), any(),
                eq(last.getStartedAt()), eq(last.getId()), anyInt());
    }

    @Test
    @DisplayName("a page link that isn't one is refused in plain words, and nothing is read")
    void badPageLink() {
        for (String bad : new String[]{"not-a-cursor", "%%%", "x".repeat(300)}) {
            ApprovalService.Reply r = reply(bad);
            assertThat(r.status()).as(bad).isEqualTo(400);
            assertThat(r.body()).isEqualTo(Map.of("error", MyRequestsService.BAD_PAGE));
        }
        verifyNoInteractions(runs, tasks, holds, records);
    }

    @Test
    @DisplayName("with no console door set, the list is empty and nothing is read")
    void noDoor() {
        props.setFrontDoorAzp(" ");
        run("turn-1", 1, "ON", null);

        ApprovalService.Reply r = reply(null);

        assertThat(items(r)).isEmpty();
        verifyNoInteractions(runs, tasks, holds, records);
    }

    @Test
    @DisplayName("never the person's words, their email or sign-in ids, a run's or request's internal id, or a card's "
            + "tool and values")
    void nothingPrivate() throws Exception {
        IntentRunEntity r = run("turn-p", 1, "ON", null);
        StoredTask t = task("turn-p", research("TSLA").send(EMAIL).build(), TaskStore.ACTIVE, null, false, OPEN_EXP);
        steps(r, 1, 0, 1, 0, 0);
        card(t, HoldStatus.PENDING, SUB, TENANT, t.id());

        String json = new ObjectMapper().writeValueAsString(reply(null).body());

        assertThat(json).contains("\"to\":\"you\"").doesNotContain(EMAIL).doesNotContain(SUB).doesNotContain(IDP)
                .doesNotContain(WORDS).doesNotContain(r.getId().toString()).doesNotContain(t.id().toString())
                .doesNotContain("mailer").doesNotContain("trace-1").doesNotContain("argsMac");
    }

    @Test
    @DisplayName("the step counts are read once for the whole page, by run, in the person's tenant")
    void countsOncePerPage() {
        IntentRunEntity a = run("turn-a", 1, "OFF", null);
        IntentRunEntity b = run("turn-b", 2, "OFF", null);

        reply(null);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Collection<UUID>> ids = ArgumentCaptor.forClass(Collection.class);
        verify(records).countRunSteps(eq(TENANT), ids.capture());
        assertThat(ids.getValue()).containsExactly(a.getId(), b.getId());
    }
}
