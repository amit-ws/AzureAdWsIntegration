package com.ws.wsAgenticSecurityGateway.intent.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureService;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.service.SampleRequestValues;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A policy test run's sample request (engine plan step 47, M6): read the way the app reads a person's message, then
 * the test step is checked against it as the request's first step, checked as On checks. Nothing is stored, the
 * reader's health isn't told, and the person's words are never logged.
 */
class SampleStepValuesTest {

    private static final String TENANT = "amitdev.local";
    private static final String DOOR = "agent-console";
    private static final String WORDS = "a private request the log must never hold";

    private final IntentCaptureService capture = mock(IntentCaptureService.class);
    private final IntentFactsService facts = mock(IntentFactsService.class);
    private final IntentModeService modes = mock(IntentModeService.class);
    private final TaskViewService views = mock(TaskViewService.class);
    private final PackStore packs = mock(PackStore.class);
    private final PackStore.DoorForms forms = new PackStore.DoorForms(Set.of("targets"), "pack-a");
    private SampleStepValues sampler;
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        sampler = new SampleStepValues(capture, facts, modes, new IntentProperties(), views);
        sampler.setPackStore(packs);
        when(packs.forms(TENANT, DOOR)).thenReturn(forms);
        when(modes.modeFor(TENANT, DOOR)).thenReturn(new StepMode(TENANT, IntentMode.ON, 4L, StepMode.Source.STORED,
                DOOR));
        when(views.summary(any(), eq(PlanState.NOT_ASKED))).thenReturn(Map.of("kind", "read"));
        when(facts.sampleFacts(any(), any(), anyString(), any(), any())).thenReturn(Map.of("intentOn", true));
        when(facts.kindsForDoor(any(), any())).thenReturn(DoorKinds.NONE);
        when(facts.kindsForDoor(TENANT, DOOR)).thenReturn(TestKinds.finance());
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(SampleStepValues.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(SampleStepValues.class)).detachAppender(logs);
    }

    private static TaskSpec spec(TaskMode mode, CaptureMethod method, String cause) {
        return TaskFixtures.spec(mode, false, List.of(new TaskTarget("ACME", 0, 4, TaskTarget.Provenance.LITERAL)), null,
                null, false, null, new CaptureInfo(method, cause, "m", "h", "p", "v"));
    }

    private void reads(TaskSpec spec) {
        when(capture.captureSample(eq(WORDS), any(), any(), anyInt())).thenReturn(
                new IntentCaptureService.CaptureResult(spec, spec.capture().method().name(), 3, List.of(), Map.of()));
    }

    private static PolicyEvaluationRequest step() {
        PolicyEvaluationRequest r = PolicyEvaluationRequest.builder().agentName("helper").action("toolCall")
                .resourceType("Tool").resourceName("lookup").arguments(Map.of("id", "ACME")).build();
        r.setActChain(List.of(Map.of("type", "human", "id", "person-sub", "idp", "https://idp.example", "verified",
                true), Map.of("type", "agent", "id", "helper", "verified", true)));
        return r;
    }

    @Test
    @DisplayName("read through the app's own forms, checked as the request's first step, as On checks it")
    void readAndChecked() {
        reads(spec(TaskMode.READ, CaptureMethod.MODEL, null));
        SampleRequestValues.Sample s = sampler.sample(TENANT, WORDS, DOOR, step());

        assertThat(s.values()).isEqualTo(Map.of("intentOn", true));
        assertThat(s.summary()).isEqualTo(Map.of("kind", "read"));
        assertThat(s.appState()).isEqualTo("On");
        assertThat(s.applies()).isTrue();
        assertThat(s.note()).isNull();

        verify(capture).captureSample(WORDS, forms, TestKinds.finance(), 10); // with the app's kinds (build order step 61)
        verify(capture, never()).capture(any(), any(), any());

        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        ArgumentCaptor<ActChain> chain = ArgumentCaptor.forClass(ActChain.class);
        ArgumentCaptor<TaskEnvelope> envelope = ArgumentCaptor.forClass(TaskEnvelope.class);
        verify(facts).sampleFacts(hop.capture(), chain.capture(), eq(TENANT), envelope.capture(), isNull());
        Hop h = hop.getValue();
        assertThat(h.capabilityType()).isEqualTo(CapabilityType.TOOL);
        assertThat(h.publicName()).isEqualTo("lookup");
        assertThat(h.arguments()).isEqualTo(Map.of("id", "ACME"));
        assertThat(h.stepMode().mode()).isEqualTo(IntentMode.ON);
        assertThat(h.stepMode().source()).isEqualTo(StepMode.Source.FAIL_SAFE);
        assertThat(h.wordsOutcome().outcome()).isEqualTo(WordsOutcome.Outcome.NONE);
        assertThat(h.sealOutcome().outcome()).isEqualTo(SealOutcome.Outcome.CARRIED);

        TaskEnvelope e = envelope.getValue();
        assertThat(e.tenant()).isEqualTo(TENANT);
        assertThat(e.turnId()).isEqualTo(SampleStepValues.SAMPLE_TURN);
        assertThat(e.owner().sub()).isEqualTo("person-sub");
        assertThat(e.owner().azp()).isEqualTo(DOOR);
        assertThat(h.sealOutcome().taskId().toString()).isEqualTo(e.id());
        assertThat(e.exp() - e.iat()).isEqualTo(new IntentProperties().getReadTaskTtl().toSeconds());
        assertThat(chain.getValue().root().id()).isEqualTo("person-sub");
    }

    @Test
    @DisplayName("the app's own setting is shown, and the note says what it means for these rules")
    void appSetting() {
        reads(spec(TaskMode.READ, CaptureMethod.MODEL, null));
        when(modes.modeFor(TENANT, DOOR)).thenReturn(new StepMode(TENANT, IntentMode.WATCH, 4L, StepMode.Source.STORED,
                DOOR));
        SampleRequestValues.Sample watch = sampler.sample(TENANT, WORDS, DOOR, step());
        assertThat(watch.appState()).isEqualTo("Watch only");
        assertThat(watch.applies()).isFalse();
        assertThat(watch.note()).isEqualTo("This app's intent checks are on Watch only, so these rules are recorded but "
                + "don't decide its steps now. The test run shows what they would decide with the checks on.");

        when(modes.modeFor(TENANT, DOOR)).thenReturn(new StepMode(TENANT, IntentMode.OFF, 4L, StepMode.Source.STORED,
                DOOR));
        SampleRequestValues.Sample off = sampler.sample(TENANT, WORDS, DOOR, step());
        assertThat(off.appState()).isEqualTo("Off");
        assertThat(off.note()).isEqualTo("This app's intent checks are off, so these rules don't decide its steps "
                + "now. The test run shows what they would decide with the checks on.");

        when(modes.modeFor(TENANT, DOOR)).thenThrow(new IllegalStateException("store down"));
        assertThat(sampler.sample(TENANT, WORDS, DOOR, step()).appState()).as("unknown reads as On").isEqualTo("On");

        when(modes.modeFor(TENANT)).thenReturn(new StepMode(TENANT, IntentMode.WATCH, 1L, StepMode.Source.STORED));
        assertThat(sampler.sample(TENANT, WORDS, null, step()).appState()).as("no app: the tenant's setting")
                .isEqualTo("Watch only");
        verify(capture).captureSample(WORDS, PackStore.DoorForms.NONE, DoorKinds.NONE, 10);
    }

    @Test
    @DisplayName("a request read with the safe defaults says so, in the Request reader card's words")
    void fallbackNotes() {
        assertThat(SampleStepValues.note(spec(TaskMode.READ, CaptureMethod.FALLBACK, ReaderCauses.NO_FORM_CAUSE),
                IntentMode.ON)).isEqualTo("This app has no request form in force for a request like this, so the safe "
                + "defaults were used: information only, nothing changed or sent.");
        assertThat(SampleStepValues.note(spec(TaskMode.READ, CaptureMethod.FALLBACK, "timeout"), IntentMode.ON))
                .isEqualTo("The request couldn't be read with confidence (too slow), so the safe defaults were used: "
                        + "information only, nothing changed or sent.");
        assertThat(SampleStepValues.note(spec(TaskMode.READ, CaptureMethod.FALLBACK, "something-new"), IntentMode.ON))
                .isEqualTo("The request couldn't be read with confidence, so the safe defaults were used: information "
                        + "only, nothing changed or sent.");
        assertThat(SampleStepValues.note(spec(TaskMode.READ, CaptureMethod.FALLBACK, "unsure"), IntentMode.OFF))
                .startsWith("The request couldn't be read with confidence (couldn't tell what was asked), so the safe "
                        + "defaults were used").endsWith("with the checks on.");
        assertThat(SampleStepValues.plain(IntentMode.ON)).isEqualTo("On");
    }

    @Test
    @DisplayName("a change request is held as long as a change request is")
    void changeRequestLifetime() {
        reads(spec(TaskMode.WRITE, CaptureMethod.MODEL, null));
        sampler.sample(TENANT, WORDS, DOOR, step());
        ArgumentCaptor<TaskEnvelope> envelope = ArgumentCaptor.forClass(TaskEnvelope.class);
        verify(facts).sampleFacts(any(), any(), anyString(), envelope.capture(), any());
        TaskEnvelope e = envelope.getValue();
        assertThat(e.exp() - e.iat()).isEqualTo(new IntentProperties().getWriteTaskTtl().toSeconds());
    }

    @Test
    @DisplayName("when the request can't be worked out: no values, a plain note, and the words never logged")
    void failureNeverLogsWords() {
        reads(spec(TaskMode.READ, CaptureMethod.MODEL, null));
        when(facts.sampleFacts(any(), any(), anyString(), any(), any()))
                .thenThrow(new IllegalArgumentException(WORDS));
        SampleRequestValues.Sample s = sampler.sample(TENANT, WORDS, DOOR, step());
        assertThat(s.values()).isEmpty();
        assertThat(s.summary()).isEmpty();
        assertThat(s.appState()).isEqualTo("On");
        assertThat(s.note()).isEqualTo("The person's request couldn't be worked out for this test run, so the intent "
                + "rules aren't shown.");
        assertThat(logs.list).hasSize(1);
        assertThat(logs.list.get(0).getFormattedMessage()).doesNotContain(WORDS)
                .contains("IllegalArgumentException");
        assertThat(logs.list.get(0).getThrowableProxy()).as("no stack trace carrying the words").isNull();
    }

    @Test
    @DisplayName("nothing is stored: no task, no state, no step counted")
    void nothingStored() {
        reads(spec(TaskMode.READ, CaptureMethod.MODEL, null));
        sampler.sample(TENANT, WORDS, DOOR, step());
        verify(facts, never()).apply(any(), any(), any(), any(), any());
        verify(facts).sampleFacts(any(), any(), anyString(), any(), any());
        verify(capture, never()).capture(any(), any(), any());
    }
}
