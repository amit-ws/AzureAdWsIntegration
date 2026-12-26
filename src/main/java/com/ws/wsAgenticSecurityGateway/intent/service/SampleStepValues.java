package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.InputSchemas;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureService;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanMaker;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.service.SampleRequestValues;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The values a person's request gives a step, for a policy test run (engine plan M6). The admin's sample request is
 * read the way the app it comes through reads a person's message (its config pack's request forms, the same reader),
 * then the test step is checked against it as the request's first step, under the labels the gateway holds now.
 *
 * <p>Nothing is stored: the request is never saved, no step, repeat or room is reserved, no count moves, and the
 * reader's health isn't told. The sample words are never logged.
 */
@Slf4j
@Component
public class SampleStepValues implements SampleRequestValues {

    /** The turn a sample request is read for: never a real one. */
    static final String SAMPLE_TURN = "policy-test-run";

    private final IntentCaptureService capture;
    private final IntentFactsService facts;
    private final IntentModeService modes;
    private final IntentProperties properties;
    private final TaskViewService views;
    private volatile PackStore packs;
    private volatile CapabilityRegistryService registry;

    public SampleStepValues(IntentCaptureService capture, IntentFactsService facts, IntentModeService modes,
                            IntentProperties properties, TaskViewService views) {
        this.capture = capture;
        this.facts = facts;
        this.modes = modes;
        this.properties = properties;
        this.views = views;
    }

    /** The config packs, for the door's request forms. Without them a sample is read with none (the safe defaults). */
    @Autowired(required = false)
    public void setPackStore(PackStore packs) {
        this.packs = packs;
    }

    /** The registry, for the test step's input form (a review naming an input the tool lacks is broken). */
    @Autowired(required = false)
    public void setCapabilityRegistry(CapabilityRegistryService registry) {
        this.registry = registry;
    }

    @Override
    public Sample sample(String tenant, String words, String door, PolicyEvaluationRequest step) {
        StepMode setting = settingOf(tenant, door);
        String appState = plain(setting.mode());
        boolean applies = setting.mode() == IntentMode.ON;
        try {
            PackStore p = packs;
            PackStore.DoorForms forms = p != null && door != null ? p.forms(tenant, door) : PackStore.DoorForms.NONE;
            // Read, and lasting, as the door's config pack says (build order steps 61 and 62).
            DoorLimits limits = DoorLimits.orGateway(facts.limitsForDoor(tenant, door), properties);
            IntentCaptureService.CaptureResult read = capture.captureSample(words, forms,
                    facts.kindsForDoor(tenant, door), limits.namedMost());
            TaskSpec spec = read.spec();
            // Build order step 114: a message that needs a plan would run nothing until the person confirms it.
            spec = spec.withPlan(PlanMaker.planFor(p != null && door != null ? p.plans(tenant, door) : DoorPlans.NONE,
                    words, spec, facts.kindsForDoor(tenant, door), limits.namedMost()));
            Instant now = Instant.now();
            Duration ttl = limits.lifetime(spec.mode() == TaskMode.WRITE || spec.sendAsked());
            String id = UUID.randomUUID().toString();
            ActChain chain = ActChain.fromClaim(step.getActChain());
            TaskEnvelope envelope = new TaskEnvelope(1, id, tenant,
                    new TaskEnvelope.Owner(chain.root() != null ? chain.root().id() : null,
                            chain.root() != null ? chain.root().idp() : null, door, null),
                    SAMPLE_TURN, CanonicalJson.s256(words), spec, now.getEpochSecond(),
                    now.plus(ttl).getEpochSecond());

            Hop hop = new Hop(kind(step.getResourceType()), step.getResourceName(),
                    step.getArguments() == null ? Map.of() : step.getArguments(), null, null);
            hop.stampMode(StepMode.failSafe(tenant, door)); // checked as On checks, whatever the app's setting
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NONE, null)); // an agent's step of the request
            hop.setSealOutcome(new SealOutcome(SealOutcome.Outcome.CARRIED, null, UUID.fromString(id)));

            Map<String, Object> values = facts.sampleFacts(hop, chain, tenant, envelope, inputSchema(step));
            // Worded as every screen words a request: the same plain pieces, never the person's words.
            return new Sample(values, views.summary(envelope, PlanState.NOT_ASKED), appState, applies, note(spec, setting.mode()));
        } catch (RuntimeException e) {
            log.warn("Policy test run: the sample request couldn't be worked out ({})", e.getClass().getSimpleName());
            return new Sample(Map.of(), Map.of(), appState, applies,
                    "The person's request couldn't be worked out for this test run, so the intent rules aren't shown.");
        }
    }

    private StepMode settingOf(String tenant, String door) {
        try {
            return door != null ? modes.modeFor(tenant, door) : modes.modeFor(tenant);
        } catch (RuntimeException e) {
            return StepMode.failSafe(tenant, door);
        }
    }

    /** The app's intent setting as the admin reads it. */
    static String plain(IntentMode mode) {
        return switch (mode) {
            case OFF -> "Off";
            case WATCH -> "Watch only";
            case ON -> "On";
        };
    }

    /** A plain note on the reading and on the app's setting; null when nothing needs saying. */
    static String note(TaskSpec spec, IntentMode mode) {
        List<String> notes = new ArrayList<>();
        if (spec.capture() != null && spec.capture().method() == CaptureMethod.FALLBACK) {
            notes.add(ReaderCauses.NO_FORM_CAUSE.equals(spec.capture().fallbackCause())
                    ? "This app has no request form in force for a request like this, so the safe defaults were used: "
                    + "information only, nothing changed or sent."
                    : "The request couldn't be read with confidence" + cause(spec.capture().fallbackCause())
                    + ", so the safe defaults were used: information only, nothing changed or sent.");
        }
        if (mode == IntentMode.OFF) {
            notes.add("This app's intent checks are off, so these rules don't decide its steps now. The test run shows "
                    + "what they would decide with the checks on.");
        } else if (mode == IntentMode.WATCH) {
            notes.add("This app's intent checks are on Watch only, so these rules are recorded but don't decide its "
                    + "steps now. The test run shows what they would decide with the checks on.");
        }
        return notes.isEmpty() ? null : String.join(" ", notes);
    }

    /** Why the reader fell back, in brackets, as the Request reader card words it; empty when it says nothing more. */
    private static String cause(String fallbackCause) {
        ReaderCauses.Reason r = ReaderCauses.reason(fallbackCause);
        return r == null || "other".equals(r.code()) ? "" : " (" + r.label().toLowerCase(Locale.ROOT) + ")";
    }

    private static CapabilityType kind(String resourceType) {
        if (resourceType == null) {
            return CapabilityType.TOOL;
        }
        try {
            return CapabilityType.valueOf(resourceType.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return CapabilityType.TOOL;
        }
    }

    private String inputSchema(PolicyEvaluationRequest step) {
        CapabilityRegistryService r = registry;
        if (r == null || step.getResourceName() == null) {
            return null;
        }
        try {
            Optional<CapabilityDescriptor> d = r.lookupByPublicName(step.getResourceName());
            // A prompt's arguments and an address template's parts too (build order step 85).
            return d.map(InputSchemas::of).orElse(null);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
