package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Build order step 72: a newer message ends the old request. The person's new request in a conversation ends their
 * earlier active requests in it, in the order of every stop (in memory, the store, the cards, the record); a request
 * whose message is older than one already made ends at once instead; two conversations never interact.
 */
class NewerMessageServiceTest {

    private static final String TENANT = "amitdev.local";
    private static final String CHAT = "chat-1";
    private static final Instant NOW = Instant.parse("2026-12-21T10:00:00Z");

    private TaskStore tasks;
    private TaskStateRegistry states;
    private HoldService holds;
    private RunStore runs;
    private GatewayAuditService audit;
    private NewerMessageService service;

    @BeforeEach
    void setUp() {
        tasks = mock(TaskStore.class);
        states = new TaskStateRegistry(new IntentProperties());
        holds = mock(HoldService.class);
        runs = mock(RunStore.class);
        audit = mock(GatewayAuditService.class);
        service = new NewerMessageService(tasks, states, holds);
        service.setRunStore(runs);
        service.setAudit(audit);
    }

    private static TaskEnvelope env(UUID id, String conversation, Long sentAt, long iat) {
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        return new TaskEnvelope(3, id.toString(), TENANT,
                new TaskEnvelope.Owner("sub-1", "idp", "agent-console", "person@example.com"), "turn-" + id, "w",
                spec, iat, iat + 900, new TaskEnvelope.Seal(TaskEnvelope.Source.PERSON, null, conversation, sentAt,
                null, "key-1"));
    }

    private static StoredTask stored(TaskEnvelope e, String status) {
        return new StoredTask(UUID.fromString(e.id()), e, status, "trace");
    }

    @Test
    @DisplayName("the person's newer message ends their earlier active request: in memory, in the store, its "
            + "open-ended cards, and a record under its run naming the newer request and run")
    void endsTheEarlier() {
        UUID oldId = UUID.randomUUID();
        UUID newId = UUID.randomUUID();
        UUID oldRun = UUID.randomUUID();
        UUID newRun = UUID.randomUUID();
        long t = NOW.getEpochSecond();
        TaskEnvelope older = env(oldId, CHAT, 1_000L, t - 60);
        TaskEnvelope newer = env(newId, CHAT, 2_000L, t);
        TaskState oldState = states.register(oldId, Instant.ofEpochSecond(older.exp()));
        when(tasks.othersInConversation(eq(newId), eq(newer), any())).thenReturn(List.of(stored(older, "ACTIVE")));
        when(tasks.supersede(oldId, NOW)).thenReturn(true);
        when(runs.runIdForTask(TENANT, oldId)).thenReturn(Optional.of(oldRun));

        NewerMessageService.Outcome o = service.requestMade(newId, newer, newRun, "ON", NOW);

        assertThat(o.ended()).isEqualTo(1);
        assertThat(o.endedItself()).isFalse();
        assertThat(oldState.isSuperseded()).isTrue();
        verify(tasks).supersede(oldId, NOW);
        verify(holds).requestSuperseded(oldId, oldState, oldRun, TENANT, NOW);
        verify(audit).auditIntentTaskSuperseded(eq(TENANT), eq(oldId), eq(newId), eq(newRun),
                eq(new RunStamp(oldRun, "ON")), any());
        verify(tasks).othersInConversation(eq(newId), eq(newer), eq(NOW.minus(NewerMessageService.LOOK_BACK)));
    }

    @Test
    @DisplayName("a request from an older message than one already made ends at once, by the newest; the newer one "
            + "is left alone")
    void olderMessageEndsItself() {
        UUID lateId = UUID.randomUUID();
        UUID newestId = UUID.randomUUID();
        UUID newestRun = UUID.randomUUID();
        long t = NOW.getEpochSecond();
        TaskEnvelope late = env(lateId, CHAT, 1_000L, t); // sent first, made last
        TaskEnvelope newest = env(newestId, CHAT, 2_000L, t - 5);
        when(tasks.othersInConversation(eq(lateId), eq(late), any())).thenReturn(List.of(stored(newest, "ACTIVE")));
        when(tasks.supersede(lateId, NOW)).thenReturn(true);
        when(runs.runIdForTask(TENANT, newestId)).thenReturn(Optional.of(newestRun));
        UUID lateRun = UUID.randomUUID();

        NewerMessageService.Outcome o = service.requestMade(lateId, late, lateRun, "ON", NOW);

        assertThat(o.endedItself()).isTrue();
        assertThat(o.ended()).isZero();
        verify(tasks).supersede(lateId, NOW);
        verify(tasks, never()).supersede(eq(newestId), any());
        verify(holds).requestSuperseded(eq(lateId), any(), eq(lateRun), eq(TENANT), eq(NOW));
        verify(audit).auditIntentTaskSuperseded(eq(TENANT), eq(lateId), eq(newestId), eq(newestRun),
                eq(new RunStamp(lateRun, "ON")), any());
    }

    @Test
    @DisplayName("only an active request still in its time ends: a stopped, already ended or lapsed one, and one "
            + "from the same moment, are left alone")
    void onlyActiveEarlier() {
        UUID newId = UUID.randomUUID();
        long t = NOW.getEpochSecond();
        TaskEnvelope newer = env(newId, CHAT, 5_000L, t);
        TaskEnvelope stopped = env(UUID.randomUUID(), CHAT, 1_000L, t - 50);
        TaskEnvelope ended = env(UUID.randomUUID(), CHAT, 2_000L, t - 40);
        TaskEnvelope lapsed = env(UUID.randomUUID(), CHAT, 3_000L, t - 1_000); // its 900 s ran out
        TaskEnvelope same = env(UUID.randomUUID(), CHAT, 5_000L, t - 10);
        when(tasks.othersInConversation(eq(newId), eq(newer), any())).thenReturn(List.of(stored(stopped, "STOPPED"),
                stored(ended, "SUPERSEDED"), stored(lapsed, "ACTIVE"), stored(same, "ACTIVE")));

        NewerMessageService.Outcome o = service.requestMade(newId, newer, null, "ON", NOW);

        assertThat(o.ended()).isZero();
        assertThat(o.endedItself()).isFalse();
        verify(tasks, never()).supersede(any(), any());
        verifyNoInteractions(holds, audit);
    }

    @Test
    @DisplayName("no conversation: nothing is looked up or ended")
    void noConversation() {
        UUID id = UUID.randomUUID();
        assertThat(service.requestMade(id, env(id, null, null, NOW.getEpochSecond()), null, "ON", NOW))
                .isEqualTo(new NewerMessageService.Outcome(0, false));
        assertThat(service.requestMade(null, null, null, "ON", NOW)).isEqualTo(new NewerMessageService.Outcome(0, false));
        verifyNoInteractions(tasks, holds, audit);
    }

    @Test
    @DisplayName("the end can't be saved: this gateway still refuses the old request's later steps and closes its "
            + "open-ended cards; nothing is recorded as ended; a failed look-up changes nothing and never throws")
    void failures() {
        UUID oldId = UUID.randomUUID();
        UUID newId = UUID.randomUUID();
        long t = NOW.getEpochSecond();
        TaskEnvelope older = env(oldId, CHAT, 1_000L, t - 60);
        TaskEnvelope newer = env(newId, CHAT, 2_000L, t);
        TaskState oldState = states.register(oldId, Instant.ofEpochSecond(older.exp()));
        when(tasks.othersInConversation(eq(newId), eq(newer), any())).thenReturn(List.of(stored(older, "ACTIVE")));
        when(tasks.supersede(oldId, NOW)).thenThrow(new IllegalStateException("db down"));

        NewerMessageService.Outcome o = service.requestMade(newId, newer, null, "ON", NOW);

        assertThat(o.ended()).isZero();
        assertThat(oldState.isSuperseded()).isTrue();
        verify(holds).requestSuperseded(oldId, oldState, null, TENANT, NOW);
        verifyNoInteractions(audit);

        UUID other = UUID.randomUUID();
        TaskEnvelope e = env(other, CHAT, 3_000L, t);
        when(tasks.othersInConversation(eq(other), eq(e), any())).thenThrow(new IllegalStateException("db down"));
        assertThat(service.requestMade(other, e, null, "ON", NOW)).isEqualTo(new NewerMessageService.Outcome(0, false));
    }

    @Test
    @DisplayName("another gateway already ended it: not recorded twice, and its cards aren't touched again")
    void alreadyEndedElsewhere() {
        UUID oldId = UUID.randomUUID();
        UUID newId = UUID.randomUUID();
        long t = NOW.getEpochSecond();
        TaskEnvelope older = env(oldId, CHAT, 1_000L, t - 60);
        TaskEnvelope newer = env(newId, CHAT, 2_000L, t);
        when(tasks.othersInConversation(eq(newId), eq(newer), any())).thenReturn(List.of(stored(older, "ACTIVE")));
        when(tasks.supersede(oldId, NOW)).thenReturn(false);

        assertThat(service.requestMade(newId, newer, null, "ON", NOW).ended()).isZero();
        verifyNoInteractions(holds, audit);
    }
}
