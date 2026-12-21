package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.FRONT_DOOR;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.IDP;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.SUB;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.TENANT;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.TURN;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.envelope;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.stored;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The person's Stop on a running request (M1 step 5, D18, D19, D33, D34). */
class RequestStopServiceTest {

    private static final ApprovalGuard.Person PERSON = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", null);

    private final TaskStore tasks = mock(TaskStore.class);
    private final HoldService holds = mock(HoldService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final IntentProperties props = new IntentProperties();
    private final TaskStateRegistry states = new TaskStateRegistry(props);
    private final PendingTurnStops pending = new PendingTurnStops();
    private final RequestStopService stops = new RequestStopService(tasks, states, holds, pending, audit, props);
    private IntentMode mode = IntentMode.ON;

    private TaskEnvelope env;
    private UUID taskId;

    @BeforeEach
    void setUp() {
        stops.setIntentModeSource(new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, mode, 1L, StepMode.Source.STORED);
            }

            @Override
            public IntentMode strictest() {
                return mode;
            }

            @Override
            public IntentMode startingValue() {
                return IntentMode.OFF;
            }
        });
        taskId = UUID.randomUUID();
        env = envelope(taskId, order("MSFT", "BUY", "10").build()).build();
        when(tasks.findOwnTurn(any(), any(), any(), any(), any())).thenReturn(Optional.empty());
    }

    private void found(StoredTask t) {
        when(tasks.findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, TURN)).thenReturn(Optional.of(t));
    }

    private TaskState state() {
        return states.get(taskId, Instant.ofEpochSecond(env.exp()));
    }

    @Test
    @DisplayName("D33: the in-memory stop first, then the store, then the cards, then the record; the On reply")
    void stopsInTheSharedOrder() {
        found(stored(env));
        List<Boolean> stoppedInMemoryWhenStored = new ArrayList<>();
        when(tasks.stop(eq(taskId), eq(TaskStore.STOP_PERSON), any())).thenAnswer(inv -> {
            stoppedInMemoryWhenStored.add(state().isStopped());
            return true;
        });

        ApprovalService.Reply r = stops.stopOwnTurn(PERSON, TURN, Instant.now());

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "stopped").containsEntry("message", RequestStopService.STOPPED_ON);
        assertThat(stoppedInMemoryWhenStored).containsExactly(true);
        assertThat(state().stopCode()).isEqualTo(TaskStore.STOP_PERSON);
        InOrder order = inOrder(tasks, holds, audit);
        order.verify(tasks).stop(eq(taskId), eq(TaskStore.STOP_PERSON), any());
        order.verify(holds).taskStopped(eq(taskId), eq(state()), eq(TaskStore.STOP_PERSON),
                eq(RequestStopService.CARD_REASON), any());
        order.verify(audit).auditIntentTaskStopped(eq(TENANT), eq(taskId), eq(TaskStore.STOP_PERSON), org.mockito.ArgumentMatchers.isNull(), any(), any());
        assertThat(pending.size()).as("a Stop that found its request keeps nothing pending").isZero();
    }

    @Test
    @DisplayName("D33: a store failure keeps the in-memory stop, still withdraws the cards, records the stop, and asks "
            + "the person to press Stop again (503)")
    void storeFailureKeepsTheStop() {
        found(stored(env));
        when(tasks.stop(any(), any(), any())).thenThrow(new IllegalStateException("database down"));

        ApprovalService.Reply r = stops.stopOwnTurn(PERSON, TURN, Instant.now());

        assertThat(r.status()).isEqualTo(503);
        assertThat(r.body()).containsEntry("error", RequestStopService.NOT_SAVED).containsEntry("tryAgain", true);
        assertThat(state().isStopped()).isTrue();
        verify(holds).taskStopped(eq(taskId), eq(state()), eq(TaskStore.STOP_PERSON), any(), any());
        verify(audit).auditIntentTaskStopped(eq(TENANT), eq(taskId), eq(TaskStore.STOP_PERSON), org.mockito.ArgumentMatchers.isNull(), any(), any());
    }

    @Test
    @DisplayName("a repeated Stop answers the same and records nothing more; so does one on a request the store "
            + "already shows stopped (after a restart)")
    void repeatsRecordNothingMore() {
        found(stored(env));
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true, false);
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).status()).isEqualTo(200);
        ApprovalService.Reply again = stops.stopOwnTurn(PERSON, TURN, Instant.now());
        assertThat(again.status()).isEqualTo(200);
        assertThat(again.body()).containsEntry("message", RequestStopService.STOPPED_ON);
        verify(audit, org.mockito.Mockito.times(1)).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());

        // A new gateway (no state in memory) and a request already stopped in the store: nothing new is recorded.
        TaskEnvelope other = envelope(UUID.randomUUID(), order("MSFT", "BUY", "10").build()).turn("turn-2").build();
        when(tasks.findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, "turn-2"))
                .thenReturn(Optional.of(stored(other, "STOPPED")));
        when(tasks.stop(eq(UUID.fromString(other.id())), any(), any())).thenReturn(false);
        assertThat(stops.stopOwnTurn(PERSON, "turn-2", Instant.now()).status()).isEqualTo(200);
        verify(audit, org.mockito.Mockito.times(1)).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("each stop is recorded once: pressed again after \"it couldn't be saved\", the store is written "
            + "without a second record; a second gateway that finds the request already stopped records nothing")
    void recordedOncePerStop() {
        found(stored(env));
        when(tasks.stop(eq(taskId), any(), any())).thenThrow(new IllegalStateException("database down"))
                .thenReturn(true);
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).status()).isEqualTo(503);
        ApprovalService.Reply again = stops.stopOwnTurn(PERSON, TURN, Instant.now());
        assertThat(again.status()).isEqualTo(200);
        assertThat(again.body()).containsEntry("message", RequestStopService.STOPPED_ON);
        verify(tasks, org.mockito.Mockito.times(2)).stop(eq(taskId), eq(TaskStore.STOP_PERSON), any());
        verify(audit, org.mockito.Mockito.times(1)).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());

        TaskStateRegistry otherGatewaysStates = new TaskStateRegistry(props);
        RequestStopService otherGateway = new RequestStopService(tasks, otherGatewaysStates, holds,
                new PendingTurnStops(), audit, props);
        found(stored(env, "STOPPED"));
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(false);
        assertThat(otherGateway.stopOwnTurn(PERSON, TURN, Instant.now()).status()).isEqualTo(200);
        assertThat(otherGatewaysStates.size()).as("no state made for an ended request").isZero();
        verify(audit, org.mockito.Mockito.times(1)).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("an already stopped request whose store write fails isn't told to press Stop again")
    void alreadyStoppedStoreFailure() {
        found(stored(env, "STOPPED"));
        when(tasks.stop(any(), any(), any())).thenThrow(new IllegalStateException("database down"));
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).status()).isEqualTo(200);
        verify(audit, never()).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("doors (step 44): a person signed in through another app stops their turn at that app's door, and the "
            + "reply follows that door's own setting")
    void stopAtTheAppsDoor() {
        ApprovalGuard.Person portal = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", null, "support-portal");
        when(tasks.findOwnTurn(TENANT, SUB, IDP, "support-portal", TURN)).thenReturn(Optional.of(stored(env)));
        when(tasks.stop(any(), any(), any())).thenReturn(true);
        stops.setIntentModeSource(new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, IntentMode.ON, 1L, StepMode.Source.STORED);
            }

            @Override
            public StepMode modeFor(String tenant, String door) {
                return "support-portal".equals(door)
                        ? new StepMode(tenant, IntentMode.WATCH, 2L, StepMode.Source.DOOR, door) : modeFor(tenant);
            }

            @Override
            public IntentMode strictest() {
                return IntentMode.ON;
            }

            @Override
            public IntentMode startingValue() {
                return IntentMode.OFF;
            }
        });
        ApprovalService.Reply r = stops.stopOwnTurn(portal, TURN, Instant.now());
        assertThat(r.body()).containsEntry("outcome", "stopped")
                .containsEntry("message", RequestStopService.STOPPED_NOT_ON);
        verify(tasks).findOwnTurn(TENANT, SUB, IDP, "support-portal", TURN);
        verify(tasks, never()).findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, TURN);
        assertThat(stops.stopOwnTurn(PERSON, "turn-9", Instant.now()).body()).as("the console person: the console "
                + "door, which follows the tenant's On").containsEntry("message", RequestStopService.STOPPED_ON);
    }

    @Test
    @DisplayName("D34: the reply follows the tenant's state at that moment; when it can't be read, the On reply")
    void replyByState() {
        found(stored(env));
        when(tasks.stop(any(), any(), any())).thenReturn(true);
        mode = IntentMode.WATCH;
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).body())
                .containsEntry("message", RequestStopService.STOPPED_NOT_ON);
        mode = IntentMode.OFF;
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).body())
                .containsEntry("message", RequestStopService.STOPPED_NOT_ON);
        stops.setIntentModeSource(new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                throw new IllegalStateException("store down");
            }

            @Override
            public IntentMode strictest() {
                return IntentMode.ON;
            }

            @Override
            public IntentMode startingValue() {
                return IntentMode.OFF;
            }
        });
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).body())
                .containsEntry("message", RequestStopService.STOPPED_ON);
    }

    @Test
    @DisplayName("D19: a Stop before the request exists is kept, and the front door applies it once the request is "
            + "made: in memory first, then stored, cards withdrawn, recorded; it applies once")
    void stopBeforeTheRequestExists() {
        ApprovalService.Reply r = stops.stopOwnTurn(PERSON, TURN, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("message", RequestStopService.STOPPED_ON);
        assertThat(pending.size()).isEqualTo(1);
        verify(tasks, never()).stop(any(), any(), any());

        found(stored(env));
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);
        PendingTurnStops.Key key = new PendingTurnStops.Key(TENANT, SUB, IDP, FRONT_DOOR, TURN);
        assertThat(stops.applyPending(key, Instant.now())).isTrue();
        assertThat(state().isStopped()).isTrue();
        verify(tasks).stop(eq(taskId), eq(TaskStore.STOP_PERSON), any());
        verify(holds).taskStopped(eq(taskId), any(), eq(TaskStore.STOP_PERSON), any(), any());
        verify(audit).auditIntentTaskStopped(eq(TENANT), eq(taskId), eq(TaskStore.STOP_PERSON), org.mockito.ArgumentMatchers.isNull(), any(), any());
        assertThat(stops.applyPending(key, Instant.now())).as("taken once").isFalse();
    }

    @Test
    @DisplayName("a kept Stop is someone's own: another person's turn with the same id isn't touched")
    void keptStopIsThePersonsOwn() {
        stops.stopOwnTurn(PERSON, TURN, Instant.now());
        PendingTurnStops.Key someoneElse = new PendingTurnStops.Key(TENANT, "other-sub", IDP, FRONT_DOOR, TURN);
        assertThat(stops.applyPending(someoneElse, Instant.now())).isFalse();
        PendingTurnStops.Key otherTenant = new PendingTurnStops.Key("tenant.b", SUB, IDP, FRONT_DOOR, TURN);
        assertThat(stops.applyPending(otherTenant, Instant.now())).isFalse();
        verify(tasks, never()).stop(any(), any(), any());
    }

    @Test
    @DisplayName("a request captured in Watch only is stopped too, so its later would-haves are refusals")
    void watchOnlyRequestIsStopped() {
        found(new StoredTask(taskId, env, "ACTIVE", "trace-1", null, true));
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);
        mode = IntentMode.WATCH;
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).status()).isEqualTo(200);
        assertThat(state().isStopped()).isTrue();
    }

    @Test
    @DisplayName("a turn id the console can't have made gets 404 and keeps nothing; a full store gets the busy 503, "
            + "and nothing was changed")
    void refusals() {
        ApprovalService.Reply bad = stops.stopOwnTurn(PERSON, "has space", Instant.now());
        assertThat(bad.status()).isEqualTo(404);
        assertThat(bad.body()).containsEntry("error", RequestStopService.NOT_FOUND);
        assertThat(stops.stopOwnTurn(PERSON, "x".repeat(65), Instant.now()).status()).isEqualTo(404);
        assertThat(pending.size()).isZero();

        for (int i = 0; i < PendingTurnStops.MAX_PER_PERSON; i++) {
            assertThat(stops.stopOwnTurn(PERSON, "turn-p" + i, Instant.now()).status()).isEqualTo(200);
        }
        ApprovalService.Reply busy = stops.stopOwnTurn(PERSON, "turn-full", Instant.now());
        assertThat(busy.status()).isEqualTo(503);
        assertThat(busy.body()).containsEntry("error", ApprovalService.BUSY).containsEntry("tryAgain", true);
        assertThat(pending.size()).isEqualTo(PendingTurnStops.MAX_PER_PERSON);

        // A full store still stops a request that exists: nothing needs keeping for it.
        found(stored(env));
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);
        assertThat(stops.stopOwnTurn(PERSON, TURN, Instant.now()).status()).isEqualTo(200);
        assertThat(state().isStopped()).isTrue();
    }

    // ── Build order step 13: an admin ends a request ───────────────────────────────────────────────────────

    private void inTenant(StoredTask t) {
        when(tasks.findInTenant(TENANT, taskId)).thenReturn(Optional.of(t));
    }

    @Test
    @DisplayName("step 13: an admin's End is the person's Stop in the same order, kept as ended by an administrator "
            + "and recorded with the admin's name and reason")
    void adminEndsInTheSharedOrder() {
        inTenant(stored(env));
        List<Boolean> stoppedInMemoryWhenStored = new ArrayList<>();
        when(tasks.stop(eq(taskId), eq(TaskStore.STOP_ADMIN), any())).thenAnswer(inv -> {
            stoppedInMemoryWhenStored.add(state().isStopped());
            return true;
        });

        ApprovalService.Reply r = stops.endForAdmin(TENANT, taskId, "admin.one", "Wrong account", Instant.now());

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "ended").containsEntry("message", RequestStopService.ENDED_ON);
        assertThat(stoppedInMemoryWhenStored).containsExactly(true);
        assertThat(state().stopCode()).isEqualTo(TaskStore.STOP_ADMIN);
        InOrder order = inOrder(tasks, holds, audit);
        order.verify(tasks).stop(eq(taskId), eq(TaskStore.STOP_ADMIN), any());
        order.verify(holds).taskStopped(eq(taskId), eq(state()), eq(TaskStore.STOP_ADMIN),
                eq(RequestStopService.ADMIN_CARD_REASON), any());
        order.verify(audit).auditIntentTaskEndedByAdmin(eq(TENANT), eq(taskId), any(), any(), eq("admin.one"),
                eq("Wrong account"));
        verify(audit, never()).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
        assertThat(StopCause.ofCard(RequestStopService.ADMIN_CARD_REASON))
                .isEqualTo(new StopCause.Withdrawn(StopCause.ADMIN, null, false));
    }

    @Test
    @DisplayName("step 13: with task checks off the End still holds, and says work already handed on may finish")
    void adminEndWithChecksOff() {
        mode = IntentMode.OFF;
        inTenant(stored(env));
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);

        ApprovalService.Reply r = stops.endForAdmin(TENANT, taskId, "admin.one", "Wrong account", Instant.now());

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "ended").containsEntry("message", RequestStopService.ENDED_NOT_ON);
        assertThat(state().isStopped()).isTrue();
    }

    @Test
    @DisplayName("step 13: a request that isn't in the admin's tenant is not found, and nothing is stopped")
    void adminEndNotFound() {
        assertThat(stops.endForAdmin(TENANT, taskId, "a", "r", Instant.now()).status()).isEqualTo(404);
        assertThat(stops.endForAdmin("other.tenant", taskId, "a", "r", Instant.now()).status()).isEqualTo(404);
        assertThat(stops.endForAdmin(TENANT, null, "a", "r", Instant.now()).status()).isEqualTo(404);
        verify(tasks, never()).stop(any(), any(), any());
        verify(holds, never()).taskStopped(any(), any(), any(), any(), any());
        verify(audit, never()).auditIntentTaskEndedByAdmin(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("step 13: a request that already stopped, or whose time ran out, says so and is left alone")
    void adminEndAlreadyOver() {
        inTenant(stored(env, TaskStore.REVOKED));
        ApprovalService.Reply stopped = stops.endForAdmin(TENANT, taskId, "a", "r", Instant.now());
        assertThat(stopped.status()).isEqualTo(200);
        assertThat(stopped.body()).containsEntry("outcome", "already-stopped")
                .containsEntry("message", RequestStopService.ALREADY_STOPPED);

        inTenant(stored(env));
        ApprovalService.Reply over = stops.endForAdmin(TENANT, taskId, "a", "r",
                Instant.ofEpochSecond(env.exp()).plusSeconds(1));
        assertThat(over.status()).isEqualTo(200);
        assertThat(over.body()).containsEntry("outcome", "already-ended")
                .containsEntry("message", RequestStopService.ALREADY_ENDED);
        verify(tasks, never()).stop(any(), any(), any());
        verify(audit, never()).auditIntentTaskEndedByAdmin(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("step 72: a request the person's newer message already ended says so to the admin, during its time "
            + "or after it, and is left alone: nothing stopped, withdrawn or recorded")
    void adminEndAfterNewerMessage() {
        inTenant(new StoredTask(taskId, env, "SUPERSEDED", "trace-1", TaskStore.END_NEWER_MESSAGE));
        for (Instant at : List.of(Instant.now(), Instant.ofEpochSecond(env.exp()).plusSeconds(1))) {
            ApprovalService.Reply r = stops.endForAdmin(TENANT, taskId, "a", "r", at);
            assertThat(r.status()).isEqualTo(200);
            assertThat(r.body()).containsEntry("outcome", "already-ended")
                    .containsEntry("message", RequestStopService.ALREADY_ENDED_NEWER);
        }
        verify(tasks, never()).stop(any(), any(), any());
        verify(holds, never()).taskStopped(any(), any(), any(), any(), any());
        verify(audit, never()).auditIntentTaskEndedByAdmin(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("step 13: a store failure keeps the End in this gateway, withdraws the cards, records it, and asks "
            + "the admin to press End again (503); a repeated End records nothing more")
    void adminEndStoreFailureAndRepeat() {
        inTenant(stored(env));
        when(tasks.stop(any(), any(), any())).thenThrow(new IllegalStateException("database down"));

        ApprovalService.Reply r = stops.endForAdmin(TENANT, taskId, "admin.one", "Wrong account", Instant.now());

        assertThat(r.status()).isEqualTo(503);
        assertThat(r.body()).containsEntry("error", RequestStopService.END_NOT_SAVED).containsEntry("tryAgain", true);
        assertThat(state().isStopped()).isTrue();
        verify(holds).taskStopped(eq(taskId), eq(state()), eq(TaskStore.STOP_ADMIN), any(), any());
        verify(audit).auditIntentTaskEndedByAdmin(eq(TENANT), eq(taskId), any(), any(), eq("admin.one"),
                eq("Wrong account"));

        org.mockito.Mockito.reset(tasks);
        inTenant(stored(env));
        when(tasks.stop(eq(taskId), eq(TaskStore.STOP_ADMIN), any())).thenReturn(true, false);
        assertThat(stops.endForAdmin(TENANT, taskId, "admin.one", "again", Instant.now()).status())
                .as("the second press saves it").isEqualTo(200);
        assertThat(stops.endForAdmin(TENANT, taskId, "admin.one", "again", Instant.now()).status()).isEqualTo(200);
        verify(audit).auditIntentTaskEndedByAdmin(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("step 13: an admin's reason is kept as one trimmed line of up to 500 characters; anything else is "
            + "refused")
    void adminReason() {
        assertThat(RequestStopService.adminReason("  Wrong\n account\t\u0000now  ")).isEqualTo("Wrong account now");
        assertThat(RequestStopService.adminReason("x".repeat(500))).hasSize(500);
        for (Object bad : new Object[]{null, "", "   ", "\n\t", "x".repeat(501), 42, java.util.List.of("a")}) {
            assertThat(RequestStopService.adminReason(bad)).as(String.valueOf(bad)).isNull();
        }
    }

    @Test
    @DisplayName("a refused sign-in is recorded only when the token itself verified, with the turn id only if it's "
            + "well formed")
    void refusedSignInRecord() {
        stops.recordRefusedSignIn(new ApprovalGuard.Refusal(401, "BAD_TOKEN", "Please sign in again.", "Bearer", null),
                TURN);
        verify(audit, never()).auditIntentApproval(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any());

        stops.recordRefusedSignIn(new ApprovalGuard.Refusal(403, "WRONG_TENANT", "Not yours.", null, PERSON), TURN);
        verify(audit).auditIntentApproval(eq(AuditEventType.INTENT_HOLD_ANSWER_REFUSED), eq(AuditStatus.DENIED),
                eq(TENANT), isNull(), isNull(), eq("person"), eq(SUB), isNull(), isNull(),
                eq(Map.of("turnId", TURN, "answer", "STOP_REQUEST", "why", "WRONG_TENANT")), anyString(), any(),
                any());
    }
}
