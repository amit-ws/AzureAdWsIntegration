package com.ws.wsAgenticSecurityGateway.intent.run;

import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Runs (M0b): every step finds the person's request it belongs to when it starts. A token the gateway issued carries
 * its run for the same tenant only; the console's call for a message is keyed by its turn; anything else gets a run of
 * its own. A run that took a step while task checks were off is marked in memory first, then in the store (retried
 * when the store fails), its task stopped and its waiting cards withdrawn. Nothing here throws into a step.
 */
class RunServiceTest {

    private static final String TENANT = "amitdev.local";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String STS = "https://gateway.local/sts/amitdev.local";
    private static final String SUB = "person-sub-1";
    private static final String TURN = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";
    private static final Instant NOW = Instant.parse("2026-12-13T10:00:00Z");

    private RunStore store;
    private TaskStateRegistry states;
    private HoldService holds;
    private GatewayAuditService audit;
    private AuditGapTracker gaps;
    private RunService runs;

    @BeforeEach
    void setUp() {
        store = mock(RunStore.class);
        StsJwtDecoder sts = mock(StsJwtDecoder.class);
        when(sts.handles(anyString())).thenAnswer(inv -> String.valueOf((Object) inv.getArgument(0))
                .startsWith("https://gateway.local/sts/"));
        states = new TaskStateRegistry(new IntentProperties());
        holds = mock(HoldService.class);
        audit = mock(GatewayAuditService.class);
        gaps = mock(AuditGapTracker.class);
        runs = new RunService(store, new IntentProperties(), sts, states);
        runs.setHoldService(holds);
        runs.setAuditService(audit);
        runs.setAuditGapTracker(gaps);
    }

    /** The console's own call for a person's message (the front door), with its turn id. */
    private static Map<String, Object> consoleAttrs() {
        Map<String, Object> raw = new HashMap<>();
        raw.put("azp", "agent-console");
        raw.put("sub", SUB);
        Map<String, Object> a = new HashMap<>();
        a.put(RequestAttributeKeys.IDP_ISSUER, IDP);
        a.put(RequestAttributeKeys.JWT_SUBJECT, SUB);
        a.put(RequestAttributeKeys.USER_IDENTITY, "person");
        a.put(RequestAttributeKeys.TOKEN_TYPE, "HUMAN_DELEGATED");
        a.put(RequestAttributeKeys.RAW_JWT_CLAIMS, raw);
        a.put(RequestAttributeKeys.TURN_ID, TURN);
        return a;
    }

    /** An agent's call on a token the gateway issued, carrying a run (or not). */
    private static Map<String, Object> agentAttrs(String runId, String tokenTenant) {
        Map<String, Object> raw = new HashMap<>();
        raw.put("sub", SUB);
        raw.put("ws_tenant", tokenTenant);
        if (runId != null) {
            raw.put("run_id", runId);
        }
        Map<String, Object> a = new HashMap<>();
        a.put(RequestAttributeKeys.IDP_ISSUER, STS);
        a.put(RequestAttributeKeys.JWT_SUBJECT, SUB);
        a.put(RequestAttributeKeys.RAW_JWT_CLAIMS, raw);
        return a;
    }

    private static Hop hop(Map<String, Object> attrs, IntentMode mode) {
        Hop h = new Hop(CapabilityType.TOOL, "market.quote", Map.of(), null, new RequestContext(null, null, attrs::get));
        h.setTraceId("trace-1");
        return Steps.stamp(h, mode, TENANT);
    }

    private static RunStore.RunRow row(UUID id) {
        return new RunStore.RunRow(id, false, null);
    }

    @Nested
    @DisplayName("finding a step's run")
    class Finding {

        @Test
        @DisplayName("memory stays bounded: more turns than the cache holds keep at most its limit, oldest dropped first")
        void cacheBounded() {
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenAnswer(inv -> row(UUID.randomUUID()));
            UUID first = null;
            for (int i = 0; i < RunService.MAX_CACHED + 50; i++) {
                Map<String, Object> attrs = consoleAttrs();
                attrs.put(RequestAttributeKeys.TURN_ID, "turn-" + i);
                Hop h = hop(attrs, IntentMode.ON);
                runs.resolve(h, TENANT, NOW);
                if (i == 0) {
                    first = h.runId();
                }
            }
            assertThat(runs.cachedCount()).isEqualTo(RunService.MAX_CACHED);

            Map<String, Object> again = consoleAttrs();
            again.put(RequestAttributeKeys.TURN_ID, "turn-0");
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(first));
            Hop h = hop(again, IntentMode.ON);
            runs.resolve(h, TENANT, NOW);
            assertThat(h.runId()).as("a dropped run is read back from the store, same id").isEqualTo(first);
        }

        @Test
        @DisplayName("the console's call for a message: one run keyed by its turn, like the turn's task")
        void consoleTurn() {
            UUID id = UUID.randomUUID();
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(id));
            Hop h = hop(consoleAttrs(), IntentMode.ON);

            RunRef ref = runs.resolve(h, TENANT, NOW);

            assertThat(ref).isEqualTo(new RunRef(id, RunOrigin.CONSOLE, false));
            assertThat(h.runId()).isEqualTo(id);
            assertThat(h.runOrigin()).isEqualTo(RunOrigin.CONSOLE);
            verify(store).findOrCreate(eq(new RunKey(TENANT, SUB, "agent-console", TURN)), eq(RunOrigin.CONSOLE),
                    eq("person"), eq("ON"), isNull(), eq(NOW));
        }

        @Test
        @DisplayName("later steps of the same turn come from memory: one store call per turn")
        void cached() {
            UUID id = UUID.randomUUID();
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(id));
            runs.resolve(hop(consoleAttrs(), IntentMode.ON), TENANT, NOW);
            Hop second = hop(consoleAttrs(), IntentMode.ON);

            runs.resolve(second, TENANT, NOW.plusSeconds(5));

            assertThat(second.runId()).isEqualTo(id);
            verify(store, times(1)).findOrCreate(any(), any(), any(), any(), any(), any());
            verify(store, never()).touch(any(), any(), any());
        }

        @Test
        @DisplayName("the console's call without a turn id gets a run keyed by its trace")
        void consoleWithoutTurn() {
            Map<String, Object> attrs = consoleAttrs();
            attrs.remove(RequestAttributeKeys.TURN_ID);
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(UUID.randomUUID()));

            RunRef ref = runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW);

            assertThat(ref.origin()).isEqualTo(RunOrigin.GATEWAY);
            verify(store).findOrCreate(eq(new RunKey(TENANT, SUB, "agent-console", "trace trace-1")),
                    eq(RunOrigin.GATEWAY), any(), any(), any(), any());
        }

        @Test
        @DisplayName("a turn id on a call that isn't the console's own sign-in doesn't name a turn")
        void turnIdFromElsewhere() {
            Map<String, Object> attrs = consoleAttrs();
            @SuppressWarnings("unchecked")
            Map<String, Object> raw = (Map<String, Object>) attrs.get(RequestAttributeKeys.RAW_JWT_CLAIMS);
            raw.put("azp", "some-other-client");
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(UUID.randomUUID()));

            RunRef ref = runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW);

            assertThat(ref.origin()).isEqualTo(RunOrigin.GATEWAY);
            verify(store).findOrCreate(eq(new RunKey(TENANT, SUB, "some-other-client", "trace trace-1")),
                    eq(RunOrigin.GATEWAY), any(), any(), any(), any());
        }

        @Test
        @DisplayName("doors (step 44): a turn id from another door that takes words names its turn; a door without "
                + "words, or another tenant's door, doesn't")
        void doorTurns() {
            DoorRegistry doors = mock(DoorRegistry.class);
            when(doors.takesWords(TENANT, "support-portal")).thenReturn(true);
            when(doors.takesWords(TENANT, "agent-console")).thenReturn(true);
            runs.setDoorRegistry(doors);
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(UUID.randomUUID()));
            Map<String, Object> attrs = consoleAttrs();
            @SuppressWarnings("unchecked")
            Map<String, Object> raw = (Map<String, Object>) attrs.get(RequestAttributeKeys.RAW_JWT_CLAIMS);
            raw.put("azp", "support-portal");

            assertThat(runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW).origin()).isEqualTo(RunOrigin.CONSOLE);
            verify(store).findOrCreate(eq(new RunKey(TENANT, SUB, "support-portal", TURN)), eq(RunOrigin.CONSOLE),
                    any(), any(), any(), any());

            raw.put("azp", "mcp-client-stateful"); // a door without words, or no door at all
            assertThat(runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW).origin()).isEqualTo(RunOrigin.GATEWAY);
            raw.put("azp", "agent-console"); // the console stays a door that takes words
            assertThat(runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW.plusSeconds(1)).origin())
                    .isEqualTo(RunOrigin.CONSOLE);
            when(doors.takesWords(TENANT, "agent-console")).thenReturn(false); // an admin set it up without words
            attrs.put(RequestAttributeKeys.TURN_ID, "2b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed");
            assertThat(runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW.plusSeconds(2)).origin())
                    .isEqualTo(RunOrigin.GATEWAY);
        }

        @Test
        @DisplayName("an agent's step joins the run sealed in the gateway's token, with one activity write")
        void carried() {
            UUID id = UUID.randomUUID();
            when(store.touch(id, TENANT, NOW)).thenReturn(Optional.of(new RunStore.RunRow(id, false, null)));
            Hop h = hop(agentAttrs(id.toString(), TENANT), IntentMode.ON);

            RunRef ref = runs.resolve(h, TENANT, NOW);

            assertThat(ref).isEqualTo(new RunRef(id, RunOrigin.CARRIED, false));
            assertThat(h.runOrigin()).isEqualTo(RunOrigin.CARRIED);
            verify(store, never()).findOrCreate(any(), any(), any(), any(), any(), any());

            runs.resolve(hop(agentAttrs(id.toString(), TENANT), IntentMode.ON), TENANT, NOW.plusSeconds(10));
            verify(store, times(1)).touch(any(), any(), any()); // within 30 seconds: from memory
            runs.resolve(hop(agentAttrs(id.toString(), TENANT), IntentMode.ON), TENANT, NOW.plusSeconds(31));
            verify(store, times(2)).touch(any(), any(), any());
        }

        @Test
        @DisplayName("a carried run whose activity can't be written keeps the run")
        void carriedTouchFails() {
            UUID id = UUID.randomUUID();
            when(store.touch(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
            Hop h = hop(agentAttrs(id.toString(), TENANT), IntentMode.ON);

            RunRef ref = runs.resolve(h, TENANT, NOW);

            assertThat(ref.runId()).isEqualTo(id);
            assertThat(h.runFailed()).isFalse();
        }

        @Test
        @DisplayName("a run sealed for another tenant is ignored: the step gets a run of its own")
        void otherTenantsRun() {
            UUID foreign = UUID.randomUUID();
            UUID own = UUID.randomUUID();
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(own));
            Hop h = hop(agentAttrs(foreign.toString(), "other.tenant"), IntentMode.ON);

            RunRef ref = runs.resolve(h, TENANT, NOW);

            assertThat(ref.runId()).isEqualTo(own);
            assertThat(ref.origin()).isEqualTo(RunOrigin.GATEWAY);
            verify(store, never()).touch(eq(foreign), any(), any());
        }

        @Test
        @DisplayName("a malformed run id in the gateway's token is ignored")
        void malformedRunId() {
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(UUID.randomUUID()));

            RunRef ref = runs.resolve(hop(agentAttrs("not-a-run", TENANT), IntentMode.ON), TENANT, NOW);

            assertThat(ref.origin()).isEqualTo(RunOrigin.GATEWAY);
            verify(store, never()).touch(any(), any(), any());
        }

        @Test
        @DisplayName("a run id on a token the gateway didn't issue is never carried")
        void runIdOnForeignToken() {
            Map<String, Object> attrs = agentAttrs(UUID.randomUUID().toString(), TENANT);
            attrs.put(RequestAttributeKeys.IDP_ISSUER, IDP);
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(UUID.randomUUID()));

            RunRef ref = runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW);

            assertThat(ref.origin()).isEqualTo(RunOrigin.GATEWAY);
            verify(store, never()).touch(any(), any(), any());
        }

        @Test
        @DisplayName("no tenant: no run, nothing stored")
        void noTenant() {
            assertThat(runs.resolve(hop(consoleAttrs(), IntentMode.ON), null, NOW)).isEqualTo(RunRef.NONE);
            assertThat(runs.resolve(hop(consoleAttrs(), IntentMode.ON), " ", NOW)).isEqualTo(RunRef.NONE);
            assertThat(runs.resolve(hop(consoleAttrs(), IntentMode.ON), "unknown", NOW)).isEqualTo(RunRef.NONE);
            verifyNoInteractions(store);
        }

        @Test
        @DisplayName("a run that can't be saved: the step has none, is marked, and the gap is counted")
        void storeFails() {
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenThrow(new IllegalStateException("db"));
            Hop h = hop(consoleAttrs(), IntentMode.ON);

            RunRef ref = runs.resolve(h, TENANT, NOW);

            assertThat(ref).isEqualTo(RunRef.NONE);
            assertThat(h.runId()).isNull();
            assertThat(h.runFailed()).isTrue();
            verify(gaps).noteDropped(AuditGapTracker.Reason.RUN_SAVE_FAILED, TENANT, NOW);
        }

        @Test
        @DisplayName("a stored Off mark comes back on the step")
        void storedOffMark() {
            UUID id = UUID.randomUUID();
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(new RunStore.RunRow(id, true, null));
            Hop h = hop(consoleAttrs(), IntentMode.ON);

            RunRef ref = runs.resolve(h, TENANT, NOW);

            assertThat(ref.offSeen()).isTrue();
            assertThat(h.runOffSeen()).isTrue();
        }

        @Test
        @DisplayName("a long user name is cut to its column")
        void longUserName() {
            Map<String, Object> attrs = consoleAttrs();
            attrs.put(RequestAttributeKeys.USER_IDENTITY, "u".repeat(400));
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(UUID.randomUUID()));

            runs.resolve(hop(attrs, IntentMode.ON), TENANT, NOW);

            ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
            verify(store).findOrCreate(any(), any(), name.capture(), any(), any(), any());
            assertThat(name.getValue()).hasSize(RunService.MAX_USERNAME);
        }
    }

    @Nested
    @DisplayName("the key of a run the gateway starts")
    class TraceKeys {

        @Test
        @DisplayName("a plain trace is the key; a long or unusual one is fingerprinted; none gets a run of its own")
        void keys() {
            assertThat(RunService.traceKey("abc-123")).isEqualTo("trace abc-123");
            String long1 = RunService.traceKey("x".repeat(500));
            assertThat(long1).startsWith("trace #").hasSizeLessThanOrEqualTo(128);
            assertThat(RunService.traceKey("x".repeat(500))).isEqualTo(long1);
            assertThat(RunService.traceKey("has space")).startsWith("trace #");
            assertThat(RunService.traceKey(null)).startsWith("trace #").isNotEqualTo(RunService.traceKey(null));
        }

        @Test
        @DisplayName("a trace key can never equal a console turn id (turn ids have no spaces)")
        void disjoint() {
            assertThat(com.ws.wsAgenticSecurityGateway.intent.model.TurnWords.validTurnId(
                    RunService.traceKey("abc"))).isFalse();
        }
    }

    @Nested
    @DisplayName("the Off mark")
    class OffMark {

        private Hop offStep(UUID runId) {
            Hop h = hop(agentAttrs(runId.toString(), TENANT), IntentMode.OFF);
            h.setRun(runId, RunOrigin.CARRIED);
            return h;
        }

        @Test
        @DisplayName("once per run: the store is marked, the task stopped, its cards withdrawn, the stop recorded")
        void marksOnce() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            TaskState state = states.register(taskId, NOW.plusSeconds(600));
            when(store.markOffStep(runId, TENANT, NOW)).thenReturn(new RunStore.OffMark(true, true, taskId, true));

            runs.noteOffStep(offStep(runId), NOW);
            runs.noteOffStep(offStep(runId), NOW);

            verify(store, times(1)).markOffStep(any(), any(), any());
            assertThat(state.isStopped()).isTrue();
            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "OFF");
            verify(audit).auditIntentTaskStopped(eq(TENANT), eq(taskId), eq(TaskStore.STOP_INTENT_OFF), org.mockito.ArgumentMatchers.isNull(),
                    eq(new RunStamp(runId, "OFF")), any());
            assertThat(runs.offSeenHere(runId)).isTrue();
        }

        @Test
        @DisplayName("a task that was already stopped isn't recorded as stopped again")
        void alreadyStopped() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.markOffStep(any(), any(), any())).thenReturn(new RunStore.OffMark(true, true, taskId, false));

            runs.noteOffStep(offStep(runId), NOW);

            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "OFF");
            verify(audit, never()).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
        }

        @Test
        @DisplayName("a store that fails keeps the mark in memory and writes it on the retry")
        void retried() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.markOffStep(any(), any(), any())).thenThrow(new IllegalStateException("db down"))
                    .thenReturn(new RunStore.OffMark(true, true, taskId, true));

            runs.noteOffStep(offStep(runId), NOW);

            assertThat(runs.pendingCount()).isEqualTo(1);
            assertThat(runs.offSeenHere(runId)).isTrue();
            verify(holds, never()).withdrawForRun(any(), any(), any(), any(), any(), any());

            runs.retryPending();

            assertThat(runs.pendingCount()).isZero();
            verify(store, times(2)).markOffStep(runId, TENANT, NOW);
            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "OFF");
        }

        @Test
        @DisplayName("a long outage: retries log together, at most once a minute; after a day the mark is given up, noted "
                + "as a gap, and this gateway still refuses the run")
        void outageQuietThenGivenUp() {
            ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> logs =
                    new ch.qos.logback.core.read.ListAppender<>();
            logs.start();
            ch.qos.logback.classic.Logger logger =
                    (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(RunService.class);
            logger.addAppender(logs);
            try {
                UUID runId = UUID.randomUUID();
                when(store.markOffStep(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
                runs.noteOffStep(offStep(runId), NOW);
                Instant start = Instant.now();
                for (int i = 0; i < 12; i++) {
                    runs.retryPending(start.plusSeconds(5L * i)); // a minute of retries
                }
                assertThat(runs.pendingCount()).isEqualTo(1);
                assertThat(logs.list).filteredOn(e -> e.getFormattedMessage().contains("still couldn't be saved"))
                        .hasSize(1);
                assertThat(logs.list).filteredOn(e -> e.getFormattedMessage().contains("kept, retried shortly"))
                        .hasSize(1);
                verify(store, times(13)).markOffStep(any(), any(), any());

                runs.retryPending(start.plus(RunService.PENDING_MAX_AGE).plusSeconds(60));

                assertThat(runs.pendingCount()).isZero();
                verify(gaps).noteDropped(eq(AuditGapTracker.Reason.RUN_SAVE_FAILED), eq(TENANT), any());
                assertThat(runs.offSeenHere(runId)).as("still refused here, from memory").isTrue();
                verify(store, times(13)).markOffStep(any(), any(), any());
            } finally {
                logger.detachAppender(logs);
            }
        }

        @Test
        @DisplayName("the retry runs on every gateway, even one whose background jobs are off")
        void retriedWithJobsOff() {
            IntentProperties noJobs = new IntentProperties();
            noJobs.setBackgroundJobs(false);
            RunService quiet = new RunService(store, noJobs, mock(StsJwtDecoder.class), states);
            quiet.setHoldService(holds);
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.markOffStep(any(), any(), any())).thenThrow(new IllegalStateException("db down"))
                    .thenReturn(new RunStore.OffMark(true, true, taskId, true));

            quiet.noteOffStep(offStep(runId), NOW);
            quiet.retryPending();

            assertThat(quiet.pendingCount()).isZero();
            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "OFF");
        }

        @Test
        @DisplayName("while the mark waits for the store, the run's next step still reads it from memory")
        void pendingReadFromMemory() {
            UUID runId = UUID.randomUUID();
            when(store.markOffStep(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
            when(store.touch(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
            runs.noteOffStep(offStep(runId), NOW);

            Hop next = hop(agentAttrs(runId.toString(), TENANT), IntentMode.ON);
            RunRef ref = runs.resolve(next, TENANT, NOW.plusSeconds(1));

            assertThat(ref.offSeen()).isTrue();
            assertThat(next.runOffSeen()).isTrue();
            assertThat(runs.offSeen(runId, TENANT)).isTrue();
        }

        @Test
        @DisplayName("a step without a run marks nothing, and nothing ever throws")
        void noRun() {
            Hop h = hop(consoleAttrs(), IntentMode.OFF);
            runs.noteOffStep(h, NOW);
            runs.noteOffStep(null, NOW);
            verifyNoInteractions(store);
        }

        @Test
        @DisplayName("a run not marked here is read from the store for an approved card's run")
        void offSeenFromStore() {
            UUID runId = UUID.randomUUID();
            IntentRunEntity row = new IntentRunEntity();
            row.setOffSeenAt(java.time.LocalDateTime.of(2026, 12, 13, 9, 0));
            when(store.find(runId, TENANT)).thenReturn(Optional.of(row));
            assertThat(runs.offSeen(runId, TENANT)).isTrue();

            UUID clean = UUID.randomUUID();
            when(store.find(clean, TENANT)).thenReturn(Optional.of(new IntentRunEntity()));
            assertThat(runs.offSeen(clean, TENANT)).isFalse();

            when(store.find(any(), eq("other"))).thenThrow(new IllegalStateException("db"));
            assertThat(runs.offSeen(clean, "other")).isFalse();
        }
    }

    @Nested
    @DisplayName("linking a request's task")
    class Linking {

        private Hop onStep(UUID runId) {
            Hop h = hop(consoleAttrs(), IntentMode.ON);
            h.setRun(runId, RunOrigin.CONSOLE);
            return h;
        }

        @Test
        @DisplayName("linked: the step uses the task")
        void linked() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.linkTask(runId, TENANT, taskId, NOW))
                    .thenReturn(new RunStore.LinkResult(RunStore.Link.LINKED, false));

            assertThat(runs.linkTask(onStep(runId), taskId, NOW)).isEqualTo(RunService.TaskLink.LINKED);
            verify(holds, never()).withdrawForRun(any(), any(), any(), any(), any(), any());
        }

        @Test
        @DisplayName("the run already took a step with checks off: the task is stopped, its cards withdrawn")
        void offSeen() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.linkTask(runId, TENANT, taskId, NOW))
                    .thenReturn(new RunStore.LinkResult(RunStore.Link.OFF_SEEN, true));

            assertThat(runs.linkTask(onStep(runId), taskId, NOW)).isEqualTo(RunService.TaskLink.OFF_SEEN);
            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "ON");
            verify(audit).auditIntentTaskStopped(eq(TENANT), eq(taskId), eq(TaskStore.STOP_INTENT_OFF), org.mockito.ArgumentMatchers.isNull(), any(), any());
        }

        @Test
        @DisplayName("a mark still in memory wins over the store: the task is stopped here")
        void memoryWins() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.markOffStep(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
            Hop off = hop(consoleAttrs(), IntentMode.OFF);
            off.setRun(runId, RunOrigin.CONSOLE);
            runs.noteOffStep(off, NOW);
            when(store.linkTask(runId, TENANT, taskId, NOW))
                    .thenReturn(new RunStore.LinkResult(RunStore.Link.LINKED, false));
            when(store.stopTaskForOff(taskId, NOW)).thenReturn(true);

            assertThat(runs.linkTask(onStep(runId), taskId, NOW)).isEqualTo(RunService.TaskLink.OFF_SEEN);
            verify(store).stopTaskForOff(taskId, NOW);
            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "ON");
        }

        @Test
        @DisplayName("a mark in memory and a store that can't link: the task is still stopped here, never used")
        void memoryWinsWhenLinkFails() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.markOffStep(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
            Hop off = hop(consoleAttrs(), IntentMode.OFF);
            off.setRun(runId, RunOrigin.CONSOLE);
            runs.noteOffStep(off, NOW);
            when(store.linkTask(runId, TENANT, taskId, NOW)).thenThrow(new IllegalStateException("db down"));
            when(store.stopTaskForOff(taskId, NOW)).thenThrow(new IllegalStateException("db down"));

            assertThat(runs.linkTask(onStep(runId), taskId, NOW)).isEqualTo(RunService.TaskLink.OFF_SEEN);
            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "ON");
            verify(audit, never()).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
        }

        @Test
        @DisplayName("a link that can't be written or finds another task: the step can't use the task")
        void failed() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.linkTask(runId, TENANT, taskId, NOW)).thenThrow(new IllegalStateException("db"));
            assertThat(runs.linkTask(onStep(runId), taskId, NOW)).isEqualTo(RunService.TaskLink.FAILED);

            UUID other = UUID.randomUUID();
            when(store.linkTask(other, TENANT, taskId, NOW))
                    .thenReturn(new RunStore.LinkResult(RunStore.Link.CONFLICT, false));
            assertThat(runs.linkTask(onStep(other), taskId, NOW)).isEqualTo(RunService.TaskLink.FAILED);
        }

        @Test
        @DisplayName("a step without a run uses the task as before runs")
        void noRun() {
            assertThat(runs.linkTask(hop(consoleAttrs(), IntentMode.ON), UUID.randomUUID(), NOW))
                    .isEqualTo(RunService.TaskLink.NO_RUN);
            verifyNoInteractions(store);
        }
    }

    @Nested
    @DisplayName("a turn that finishes a request's answer (build order step 71)")
    class Finishing {

        private Hop onStep(UUID runId) {
            Hop h = hop(consoleAttrs(), IntentMode.ON);
            h.setRun(runId, RunOrigin.CONSOLE);
            return h;
        }

        @Test
        @DisplayName("linked: the turn's run finishes the request, known from memory after, with no read per step")
        void linked() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            UUID original = UUID.randomUUID();
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(runId));
            Hop step = hop(consoleAttrs(), IntentMode.ON);
            runs.resolve(step, TENANT, NOW);
            when(store.linkFinish(runId, TENANT, taskId, original, NOW))
                    .thenReturn(new RunStore.LinkResult(RunStore.Link.LINKED, false));
            assertThat(runs.linkFinish(step, taskId, original, NOW)).isEqualTo(RunService.TaskLink.LINKED);
            assertThat(runs.finishTaskOf(step)).isEqualTo(taskId);
            verify(store, never()).find(any(), any());
            verify(store, never()).linkTask(any(), any(), any(), any());
        }

        @Test
        @DisplayName("an ordinary turn's run, once known, finishes nothing: no read per step")
        void ordinaryRunFromMemory() {
            when(store.findOrCreate(any(), any(), any(), any(), any(), any())).thenReturn(row(UUID.randomUUID()));
            Hop step = hop(consoleAttrs(), IntentMode.ON);
            runs.resolve(step, TENANT, NOW);
            UUID runId = step.runId();
            assertThat(runId).isNotNull();
            assertThat(runs.finishTaskOf(step)).isNull();
            verify(store, never()).find(any(), any());
        }

        @Test
        @DisplayName("not known here: read from the store, in the step's tenant only; a failed read finishes nothing")
        void fromTheStore() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            Hop step = onStep(runId);
            when(store.find(runId, TENANT)).thenReturn(Optional.of(com.ws.wsAgenticSecurityGateway.intent.run
                    .IntentRunEntity.builder().id(runId)
                    .wsTenantName(TENANT).finishTaskId(taskId).build()));
            assertThat(runs.finishTaskOf(step)).isEqualTo(taskId);
            when(store.find(runId, TENANT)).thenThrow(new IllegalStateException("db down"));
            assertThat(runs.finishTaskOf(step)).isNull();
            assertThat(runs.finishTaskOf(hop(consoleAttrs(), IntentMode.ON))).as("no run").isNull();
        }

        @Test
        @DisplayName("a run already used for another request, or a link that can't be written: the turn can't use it")
        void conflictOrFailure() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.linkFinish(runId, TENANT, taskId, null, NOW))
                    .thenReturn(new RunStore.LinkResult(RunStore.Link.CONFLICT, false));
            assertThat(runs.linkFinish(onStep(runId), taskId, null, NOW)).isEqualTo(RunService.TaskLink.FAILED);
            when(store.linkFinish(runId, TENANT, taskId, null, NOW)).thenThrow(new IllegalStateException("db"));
            assertThat(runs.linkFinish(onStep(runId), taskId, null, NOW)).isEqualTo(RunService.TaskLink.FAILED);
            assertThat(runs.linkFinish(hop(consoleAttrs(), IntentMode.ON), taskId, null, NOW))
                    .isEqualTo(RunService.TaskLink.NO_RUN);
        }

        @Test
        @DisplayName("the turn's run already took a step with checks off: the request is stopped, its cards withdrawn")
        void offSeen() {
            UUID runId = UUID.randomUUID();
            UUID taskId = UUID.randomUUID();
            when(store.linkFinish(runId, TENANT, taskId, null, NOW))
                    .thenReturn(new RunStore.LinkResult(RunStore.Link.OFF_SEEN, true));
            assertThat(runs.linkFinish(onStep(runId), taskId, null, NOW)).isEqualTo(RunService.TaskLink.OFF_SEEN);
            verify(holds).withdrawForRun(taskId, runId, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, NOW, "ON");
        }

        @Test
        @DisplayName("the run a request belongs to; none when it can't be read")
        void runOfARequest() {
            UUID taskId = UUID.randomUUID();
            UUID runId = UUID.randomUUID();
            when(store.runIdForTask(TENANT, taskId)).thenReturn(Optional.of(runId));
            assertThat(runs.runIdForTask(TENANT, taskId)).isEqualTo(runId);
            when(store.runIdForTask(TENANT, taskId)).thenThrow(new IllegalStateException("db"));
            assertThat(runs.runIdForTask(TENANT, taskId)).isNull();
        }
    }

    @Nested
    @DisplayName("why a message got no request (build order step 19)")
    class NoRequestNote {

        private Hop withRun(IntentMode mode, UUID id) {
            Hop h = hop(consoleAttrs(), mode);
            h.setRun(id, RunOrigin.CONSOLE);
            return h;
        }

        @Test
        @DisplayName("noted on the step's run with the step's state, once per run on this gateway")
        void notedOnce() {
            UUID id = UUID.randomUUID();
            runs.noteNoTask(withRun(IntentMode.ON, id), TENANT, "too-many-messages", NOW);
            runs.noteNoTask(withRun(IntentMode.ON, id), TENANT, "not-saved", NOW);
            org.mockito.Mockito.verify(store).noteNoTask(id, TENANT, "too-many-messages", "ON", NOW);
            org.mockito.Mockito.verifyNoMoreInteractions(store);

            UUID watched = UUID.randomUUID();
            runs.noteNoTask(withRun(IntentMode.WATCH, watched), TENANT, "too-many-messages", NOW);
            org.mockito.Mockito.verify(store).noteNoTask(watched, TENANT, "too-many-messages", "WATCH", NOW);
        }

        @Test
        @DisplayName("a step with the checks off, or with no run, notes nothing")
        void offOrNoRun() {
            runs.noteNoTask(withRun(IntentMode.OFF, UUID.randomUUID()), TENANT, "checks-off", NOW);
            runs.noteNoTask(hop(consoleAttrs(), IntentMode.ON), TENANT, "checks-off", NOW);
            runs.noteNoTask(null, TENANT, "checks-off", NOW);
            runs.noteNoTask(withRun(IntentMode.ON, UUID.randomUUID()), null, "checks-off", NOW);
            org.mockito.Mockito.verifyNoInteractions(store);
        }

        @Test
        @DisplayName("a write that fails never throws, and a later step of the same message may note it")
        void failedWriteRetried() {
            UUID id = UUID.randomUUID();
            org.mockito.Mockito.doThrow(new IllegalStateException("db down")).doReturn(true).when(store)
                    .noteNoTask(eq(id), eq(TENANT), anyString(), anyString(), any());
            runs.noteNoTask(withRun(IntentMode.ON, id), TENANT, "not-saved", NOW);
            runs.noteNoTask(withRun(IntentMode.ON, id), TENANT, "not-saved", NOW);
            org.mockito.Mockito.verify(store, org.mockito.Mockito.times(2)).noteNoTask(id, TENANT, "not-saved", "ON",
                    NOW);
        }
    }

    @Test
    @DisplayName("step 73: a turn refused while an earlier answer ran is known as such for its later calls; any other "
            + "reason, none, or a record that can't be read is not")
    void waitedForEarlier() {
        RunKey key = new RunKey("acme", "sub-1", "agent-console", "turn-9");
        when(store.noTaskCause(key)).thenReturn(java.util.Optional.of(
                com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses.EARLIER_RUNNING));
        assertThat(runs.waitedForEarlier("acme", "sub-1", "agent-console", "turn-9")).isTrue();
        when(store.noTaskCause(key)).thenReturn(java.util.Optional.of(
                com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses.TOO_MANY_MESSAGES));
        assertThat(runs.waitedForEarlier("acme", "sub-1", "agent-console", "turn-9")).isFalse();
        when(store.noTaskCause(key)).thenReturn(java.util.Optional.empty());
        assertThat(runs.waitedForEarlier("acme", "sub-1", "agent-console", "turn-9")).isFalse();
        when(store.noTaskCause(key)).thenThrow(new IllegalStateException("db down"));
        assertThat(runs.waitedForEarlier("acme", "sub-1", "agent-console", "turn-9")).isFalse();
    }
}
