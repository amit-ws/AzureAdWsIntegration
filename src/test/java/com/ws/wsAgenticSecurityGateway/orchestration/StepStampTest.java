package com.ws.wsAgenticSecurityGateway.orchestration;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedCall;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedRun;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import org.slf4j.MDC;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Each step is stamped once, when it starts, with its tenant and intent state (M0b), and every decision about the step
 * reads that stamp. A hop nobody stamped counts as On. The one run of an approved call is stamped On in every state.
 * While a step runs, its state is in the log context, so every record it writes says which state decided it; nothing
 * of it is left on the thread afterwards.
 */
class StepStampTest {

    private static final String TOOL = "alphavantage_GLOBAL_QUOTE";

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final IntentFactsService facts = mock(IntentFactsService.class);
    private final HoldService holds = mock(HoldService.class);
    private HopOrchestrator orchestrator;
    /** The log context as the step saw it, read at its first registry call. */
    private final Map<String, String> duringStep = new HashMap<>();

    @BeforeEach
    void setUp() {
        orchestrator = new HopOrchestrator(mock(CapabilityRegistryService.class), audit,
                mock(InFlightRequestRegistry.class), new ObjectMapper(), agents,
                mock(AgentCapabilityFilterService.class), mock(CedarPolicyEngine.class),
                mock(PolicyContextBuilder.class), List.of(), mock(HopTokenMinter.class), mock(ActChainBuilder.class),
                mock(EgressClassificationService.class));
        when(audit.resolveTenant(any())).thenReturn("session.tenant");
        doAnswer(inv -> {
            remember();
            return null;
        }).when(agents).recordRequest(any());
        when(agents.getAgent(any())).thenAnswer(inv -> {
            remember();
            return java.util.Optional.empty(); // the approved run stops at its first check
        });
        MDC.clear();
    }

    @AfterEach
    void tearDown() {
        MDC.clear();
    }

    private void remember() {
        for (String k : new String[]{"wsTenant", HopOrchestrator.MDC_INTENT_MODE, HopOrchestrator.MDC_MODE_VERSION,
                HopOrchestrator.MDC_MODE_SOURCE, HopOrchestrator.MDC_RUN_ID, HopOrchestrator.MDC_STEP_EFFECT,
                HopOrchestrator.MDC_LABEL_ID, HopOrchestrator.MDC_LABEL_VERSION, HopOrchestrator.MDC_INTENT_DOOR}) {
            duringStep.put(k, MDC.get(k));
        }
    }

    private static Hop hop() {
        return new Hop(CapabilityType.TOOL, TOOL, Map.of("symbol", "TSLA"), null, RequestContext.empty());
    }

    private static void noModeKeysLeft() {
        assertThat(MDC.get(HopOrchestrator.MDC_INTENT_MODE)).isNull();
        assertThat(MDC.get(HopOrchestrator.MDC_MODE_VERSION)).isNull();
        assertThat(MDC.get(HopOrchestrator.MDC_MODE_SOURCE)).isNull();
        assertThat(MDC.get(HopOrchestrator.MDC_STEP_EFFECT)).isNull();
        assertThat(MDC.get(HopOrchestrator.MDC_LABEL_ID)).isNull();
        assertThat(MDC.get(HopOrchestrator.MDC_LABEL_VERSION)).isNull();
        assertThat(MDC.get(HopOrchestrator.MDC_INTENT_DOOR)).isNull();
    }

    // ── The hop itself ───────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an unstamped hop counts as On, with no tenant; the first stamp wins, a later one is ignored and "
            + "logged")
    void oneStampPerStep() {
        Hop h = hop();
        assertThat(h.stepMode()).isEqualTo(StepMode.failSafe(null));

        Logger logger = (Logger) LoggerFactory.getLogger(Hop.class);
        ListAppender<ILoggingEvent> logs = new ListAppender<>();
        logs.start();
        logger.addAppender(logs);
        try {
            h.stampMode(null);
            assertThat(h.stepMode().source()).as("a null stamp is ignored").isEqualTo(StepMode.Source.FAIL_SAFE);
            Steps.stamp(h, IntentMode.OFF, "acme");
            Steps.stamp(h, IntentMode.ON, "other");
            assertThat(h.stepMode()).isEqualTo(new StepMode("acme", IntentMode.OFF, 0L,
                    StepMode.Source.STARTING_VALUE));
            assertThat(logs.list).singleElement().satisfies(e -> {
                assertThat(e.getLevel().toString()).isEqualTo("WARN");
                assertThat(e.getFormattedMessage()).contains("already runs in intent state off (STARTING_VALUE)")
                        .contains("is ignored");
            });
        } finally {
            logger.detachAppender(logs);
        }
    }

    // ── A step through the orchestrator ──────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a step is stamped once from the mode source, in the session's tenant; the state is in the log "
            + "context while it runs and gone after")
    void stampedOnceFromTheSource() {
        AtomicInteger asked = new AtomicInteger();
        orchestrator.setIntentModeSource(new FixedSource(IntentMode.OFF, 4L, asked));
        Hop h = hop();
        orchestrator.handle(h);

        assertThat(asked.get()).as("the state is read once per step").isEqualTo(1);
        assertThat(h.stepMode()).isEqualTo(new StepMode("session.tenant", IntentMode.OFF, 4L,
                StepMode.Source.STORED));
        assertThat(duringStep).containsEntry(HopOrchestrator.MDC_INTENT_MODE, "OFF")
                .containsEntry(HopOrchestrator.MDC_MODE_VERSION, "4")
                .containsEntry(HopOrchestrator.MDC_MODE_SOURCE, "STORED")
                .containsEntry("wsTenant", "session.tenant");
        noModeKeysLeft();
        assertThat(MDC.get("wsTenant")).as("the step's own tenant entry goes too").isNull();
    }

    @Test
    @DisplayName("build order step 17: what a step does is in its log context in Off, Watch only and On alike, so "
            + "every record it writes says it; gone after the step")
    void effectInEveryState() {
        orchestrator.setIntentFactsService(facts);
        when(facts.stepEffect(any())).thenReturn("SEND");
        for (IntentMode mode : IntentMode.values()) {
            duringStep.clear();
            orchestrator.setIntentModeSource(Steps.modes(mode));
            orchestrator.handle(hop());
            assertThat(duringStep).as(mode.name()).containsEntry(HopOrchestrator.MDC_INTENT_MODE, mode.name())
                    .containsEntry(HopOrchestrator.MDC_STEP_EFFECT, "SEND");
            noModeKeysLeft();
        }
    }

    @Test
    @DisplayName("build order step 17: a step whose effect can't be told has none in its log context, also when an "
            + "earlier one was left there; with no facts service, none either")
    void effectNotKnown() {
        orchestrator.setIntentModeSource(Steps.modes(IntentMode.WATCH));
        MDC.put(HopOrchestrator.MDC_STEP_EFFECT, "READ");
        orchestrator.handle(hop());
        assertThat(duringStep.get(HopOrchestrator.MDC_STEP_EFFECT)).as("no facts service").isNull();
        noModeKeysLeft();

        orchestrator.setIntentFactsService(facts);
        when(facts.stepEffect(any())).thenReturn(null);
        MDC.put(HopOrchestrator.MDC_STEP_EFFECT, "READ");
        orchestrator.handle(hop());
        assertThat(duringStep.get(HopOrchestrator.MDC_STEP_EFFECT)).as("not known").isNull();
        noModeKeysLeft();
    }

    @Test
    @DisplayName("build order step 35: the label that decides a step (id and version) is in its log context in every "
            + "state, so every record it writes names it; none when no label applies, also when an earlier one was "
            + "left there; gone after the step")
    void labelInEveryState() {
        orchestrator.setIntentFactsService(facts);
        TestLabels.Fake labels = TestLabels.fake();
        StoredLabel first = labels.putAt("alphavantage", "GLOBAL_QUOTE", new ToolLabel(CapabilityType.TOOL, TOOL,
                ToolEffect.READ, "symbol", false, null, null, null, false, "n"), "a".repeat(43));
        StoredLabel label = labels.set(first.id(), 4, com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus.APPROVED);
        when(facts.stepLabel(any())).thenReturn(java.util.Optional.of(label));
        for (IntentMode mode : IntentMode.values()) {
            duringStep.clear();
            orchestrator.setIntentModeSource(Steps.modes(mode));
            orchestrator.handle(hop());
            assertThat(duringStep).as(mode.name()).containsEntry(HopOrchestrator.MDC_LABEL_ID, label.id().toString())
                    .containsEntry(HopOrchestrator.MDC_LABEL_VERSION, "4");
            noModeKeysLeft();
        }
        when(facts.stepLabel(any())).thenReturn(java.util.Optional.empty());
        MDC.put(HopOrchestrator.MDC_LABEL_ID, label.id().toString());
        MDC.put(HopOrchestrator.MDC_LABEL_VERSION, "4");
        duringStep.clear();
        orchestrator.handle(hop());
        assertThat(duringStep.get(HopOrchestrator.MDC_LABEL_ID)).as("none applies").isNull();
        assertThat(duringStep.get(HopOrchestrator.MDC_LABEL_VERSION)).as("none applies").isNull();
        noModeKeysLeft();
    }

    @Test
    @DisplayName("one tenant per step: the tenant the stateless door put in the log context comes first, and stays")
    void doorTenantFirst() {
        orchestrator.setIntentModeSource(Steps.modes(IntentMode.ON));
        MDC.put("wsTenant", "door.tenant");
        Hop h = hop();
        orchestrator.handle(h);
        assertThat(h.stepMode().tenant()).isEqualTo("door.tenant");
        assertThat(MDC.get("wsTenant")).as("the door's entry is the door's to remove").isEqualTo("door.tenant");
        noModeKeysLeft();
    }

    @Test
    @DisplayName("build order step 44: a step through a door is stamped with the door and its own setting; a door "
            + "that follows the tenant keeps the tenant's; the door is in the log context while the step runs")
    void doorStamp() {
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.stepDoor(any(), eq("signed.tenant"))).thenReturn("agent-console");
        orchestrator.setDoorRegistry(doors);
        orchestrator.setIntentModeSource(new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, IntentMode.ON, 7L, StepMode.Source.STORED);
            }

            @Override
            public StepMode modeFor(String tenant, String door) {
                return "agent-console".equals(door)
                        ? new StepMode(tenant, IntentMode.WATCH, 3L, StepMode.Source.DOOR, door) : modeFor(tenant);
            }

            @Override
            public IntentMode strictest() {
                return IntentMode.ON;
            }

            @Override
            public IntentMode startingValue() {
                return IntentMode.ON;
            }
        });
        Hop h = new Hop(CapabilityType.TOOL, TOOL, Map.of("symbol", "TSLA"), null, new RequestContext(null, null,
                Map.<String, Object>of(RequestAttributeKeys.TENANT, "signed.tenant")::get));
        orchestrator.handle(h);
        assertThat(h.stepMode()).isEqualTo(new StepMode("signed.tenant", IntentMode.WATCH, 3L,
                StepMode.Source.DOOR, "agent-console"));
        assertThat(duringStep).containsEntry(HopOrchestrator.MDC_INTENT_DOOR, "agent-console")
                .containsEntry(HopOrchestrator.MDC_MODE_SOURCE, "DOOR")
                .containsEntry(HopOrchestrator.MDC_INTENT_MODE, "WATCH");
        noModeKeysLeft();

        // a door the registry can't work out: no door, the tenant's setting
        when(doors.stepDoor(any(), eq("signed.tenant"))).thenThrow(new IllegalStateException("broken"));
        Hop other = new Hop(CapabilityType.TOOL, TOOL, Map.of("symbol", "TSLA"), null, new RequestContext(null, null,
                Map.<String, Object>of(RequestAttributeKeys.TENANT, "signed.tenant")::get));
        duringStep.clear();
        orchestrator.handle(other);
        assertThat(other.stepMode()).isEqualTo(new StepMode("signed.tenant", IntentMode.ON, 7L,
                StepMode.Source.STORED));
        assertThat(duringStep.get(HopOrchestrator.MDC_INTENT_DOOR)).isNull();
        noModeKeysLeft();
    }

    @Test
    @DisplayName("M0b step 4: the tenant the door decided from the sign-in comes first, over the log context and the "
            + "session's; the log context is put back after the step")
    void decidedTenantFirst() {
        orchestrator.setIntentModeSource(Steps.modes(IntentMode.ON));
        MDC.put("wsTenant", "door.tenant");
        Hop h = new Hop(CapabilityType.TOOL, TOOL, Map.of("symbol", "TSLA"), null, new RequestContext(null, null,
                Map.<String, Object>of(RequestAttributeKeys.TENANT, "signed.tenant")::get));
        orchestrator.handle(h);
        assertThat(h.stepMode().tenant()).isEqualTo("signed.tenant");
        assertThat(duringStep).containsEntry("wsTenant", "signed.tenant");
        assertThat(MDC.get("wsTenant")).as("the door's entry is back").isEqualTo("door.tenant");
        noModeKeysLeft();
    }

    @Test
    @DisplayName("M0b step 4: with no tenant in the log context, the decided tenant is put there for the step and "
            + "taken out after")
    void decidedTenantWithoutLogContext() {
        orchestrator.setIntentModeSource(Steps.modes(IntentMode.OFF));
        Hop h = new Hop(CapabilityType.TOOL, TOOL, Map.of("symbol", "TSLA"), null, new RequestContext(null, null,
                Map.<String, Object>of(RequestAttributeKeys.TENANT, "signed.tenant")::get));
        orchestrator.handle(h);
        assertThat(h.stepMode().tenant()).isEqualTo("signed.tenant");
        assertThat(duringStep).containsEntry("wsTenant", "signed.tenant");
        assertThat(MDC.get("wsTenant")).isNull();
        noModeKeysLeft();
    }

    @Test
    @DisplayName("no mode source, a source that fails, or one that answers nothing: the step runs in On")
    void failSafe() {
        Hop none = hop();
        orchestrator.handle(none);
        assertThat(none.stepMode()).isEqualTo(StepMode.failSafe("session.tenant"));

        orchestrator.setIntentModeSource(new FixedSource(null, 0L, new AtomicInteger()));
        Hop nothing = hop();
        orchestrator.handle(nothing);
        assertThat(nothing.stepMode()).isEqualTo(StepMode.failSafe("session.tenant"));

        IntentModeSource failing = mock(IntentModeSource.class);
        when(failing.modeFor(any())).thenThrow(new IllegalStateException("store down"));
        orchestrator.setIntentModeSource(failing);
        Hop failed = hop();
        orchestrator.handle(failed);
        assertThat(failed.stepMode()).isEqualTo(StepMode.failSafe("session.tenant"));
        noModeKeysLeft();
    }

    // ── The one run of an approved call ──────────────────────────────────────────────────────────────

    private ApprovedCall call() {
        ActChain chain = new ActChain(List.of(Principal.human("person-sub", "person", "idp", true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(TOOL).build();
        return new ApprovedCall(UUID.randomUUID(), "hold.tenant", new TaskRef(UUID.randomUUID(), "s256"), TOOL,
                "alphavantage", "GLOBAL_QUOTE", "MCP", UUID.randomUUID(), "session-1", chain, request,
                List.of("ask-rule"), "trace-held", "corr-held");
    }

    @Test
    @DisplayName("an approved run is stamped On in the hold's tenant, at version 0 with no mode source, and leaves no "
            + "state on the approving thread")
    void approvedRunWithoutSource() {
        orchestrator.setIntentFactsService(facts);
        orchestrator.setHoldService(holds);
        Hop h = hop();
        ApprovedRun r = orchestrator.runApproved(call(), h, () -> true);
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(h.stepMode()).isEqualTo(StepMode.approvedCard("hold.tenant", 0L));
        assertThat(duringStep).containsEntry(HopOrchestrator.MDC_INTENT_MODE, "ON")
                .containsEntry(HopOrchestrator.MDC_MODE_VERSION, "0")
                .containsEntry(HopOrchestrator.MDC_MODE_SOURCE, "APPROVED_CARD");
        noModeKeysLeft();
        assertThat(MDC.getCopyOfContextMap()).as("nothing at all was left").isNullOrEmpty();
    }

    @Test
    @DisplayName("an approved run is On even when its tenant is in Off now, with the tenant's version; the approving "
            + "request's own log context comes back unchanged")
    void approvedRunInOff() {
        orchestrator.setIntentFactsService(facts);
        orchestrator.setHoldService(holds);
        orchestrator.setIntentModeSource(new FixedSource(IntentMode.OFF, 9L, new AtomicInteger()));
        when(facts.stepEffect(any())).thenReturn("WRITE");
        MDC.put("traceId", "approver-trace");
        Hop h = hop();
        orchestrator.runApproved(call(), h, () -> true);
        assertThat(h.stepMode()).isEqualTo(StepMode.approvedCard("hold.tenant", 9L));
        assertThat(duringStep).containsEntry(HopOrchestrator.MDC_INTENT_MODE, "ON")
                .containsEntry(HopOrchestrator.MDC_MODE_VERSION, "9")
                .containsEntry(HopOrchestrator.MDC_STEP_EFFECT, "WRITE")
                .containsEntry("wsTenant", "hold.tenant");
        assertThat(MDC.getCopyOfContextMap()).containsExactly(Map.entry("traceId", "approver-trace"));
    }

    /** Every tenant in one state, at one version, counted. */
    private record FixedSource(IntentMode mode, long version, AtomicInteger asked) implements IntentModeSource {
        @Override
        public StepMode modeFor(String tenant) {
            asked.incrementAndGet();
            return mode == null ? null : new StepMode(tenant, mode, version, StepMode.Source.STORED);
        }

        @Override
        public IntentMode strictest() {
            return mode;
        }

        @Override
        public IntentMode startingValue() {
            return mode;
        }
    }

    // ── The step's run (M0b step 6) ──────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a step's run is set once: the first wins, a half-given one is ignored")
    void oneRunPerStep() {
        Hop h = hop();
        assertThat(h.runId()).isNull();
        h.setRun(UUID.randomUUID(), null);
        h.setRun(null, com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CONSOLE);
        assertThat(h.runId()).isNull();
        UUID first = UUID.randomUUID();
        h.setRun(first, com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CONSOLE);
        h.setRun(UUID.randomUUID(), com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CARRIED);
        assertThat(h.runId()).isEqualTo(first);
        assertThat(h.runOrigin()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CONSOLE);
        assertThat(h.runFailed()).isFalse();
        assertThat(h.runOffSeen()).isFalse();
    }

    @Test
    @DisplayName("the step's run is found after its stamp, in the stamped tenant; it is in the log context while the "
            + "step runs, and the outer one is back after")
    void runInLogContext() {
        orchestrator.setIntentModeSource(Steps.modes(IntentMode.ON));
        com.ws.wsAgenticSecurityGateway.intent.run.RunService runs =
                mock(com.ws.wsAgenticSecurityGateway.intent.run.RunService.class);
        UUID run = UUID.randomUUID();
        when(runs.resolve(any(), any(), any())).thenAnswer(inv -> {
            Hop h = inv.getArgument(0);
            assertThat(h.stepMode().tenant()).as("stamped first").isEqualTo(inv.getArgument(1));
            h.setRun(run, com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CONSOLE);
            return null;
        });
        orchestrator.setRunService(runs);
        MDC.put(HopOrchestrator.MDC_RUN_ID, "outer");

        Hop h = hop();
        orchestrator.handle(h);

        assertThat(h.runId()).isEqualTo(run);
        assertThat(duringStep).containsEntry(HopOrchestrator.MDC_RUN_ID, run.toString());
        assertThat(MDC.get(HopOrchestrator.MDC_RUN_ID)).isEqualTo("outer");
    }

    @Test
    @DisplayName("a step without a run has none in its log context, also when an outer one was there; a run service "
            + "that throws leaves the step marked, never thrown at")
    void noRun() {
        orchestrator.setIntentModeSource(Steps.modes(IntentMode.OFF));
        MDC.put(HopOrchestrator.MDC_RUN_ID, "outer");
        Hop plain = hop();
        orchestrator.handle(plain);
        assertThat(plain.runId()).isNull();
        assertThat(duringStep.get(HopOrchestrator.MDC_RUN_ID)).isNull();
        assertThat(MDC.get(HopOrchestrator.MDC_RUN_ID)).isEqualTo("outer");

        com.ws.wsAgenticSecurityGateway.intent.run.RunService runs =
                mock(com.ws.wsAgenticSecurityGateway.intent.run.RunService.class);
        when(runs.resolve(any(), any(), any())).thenThrow(new IllegalStateException("boom"));
        orchestrator.setRunService(runs);
        Hop failing = hop();
        orchestrator.handle(failing);
        assertThat(failing.runFailed()).isTrue();
        assertThat(failing.runId()).isNull();
    }
}
