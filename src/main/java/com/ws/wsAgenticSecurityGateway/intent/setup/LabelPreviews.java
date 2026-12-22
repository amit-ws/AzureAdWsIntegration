package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

/**
 * Labels tried in preview (build order step 42), the way Entra's report-only policies and Purview's simulation mode
 * work: a label an open draft proposes is worked out for every step through its tool while the label in force (or,
 * with none, the rules for a tool nobody reviewed) still decides. What it would have done is only recorded, step by
 * step, and counted beside what really happened, so an admin can see how a label would decide before it decides
 * anything.
 *
 * <p>A preview applies to a step only while it runs and is within its time, its draft is still open, the step goes to
 * the same tool or skill, and the server or agent is reached at the address the draft was written for. It is worked
 * out in On and in Watch only (there beside what On would have done), never in Off and never for a run the person
 * approved. Its records are written on their own thread; when that falls behind a step goes unrecorded and is counted
 * as such.
 */
@Slf4j
@Component
public class LabelPreviews {

    /** At most this many labels in preview per tenant at once: each adds a second policy check to its tool's steps. */
    public static final int MAX_RUNNING = 20;
    /** How long a preview may run, in days, and how long by default. */
    public static final int MIN_DAYS = 1;
    public static final int MAX_DAYS = 30;
    public static final int DEFAULT_DAYS = 7;
    /** Previews that ended this many days ago or less are still listed. */
    static final int ENDED_LISTED_DAYS = 30;
    /** How long a tenant's running previews are kept in memory between reads. */
    static final long REFRESH_NANOS = 5_000_000_000L;

    private final IntentLabelPreviewRepository previews;
    private final IntentPreviewStepRepository steps;
    private final IntentLabelDraftRepository drafts;
    private final ToolLabelCatalog catalog;
    private final CapabilityRegistryService registry;
    private final Executor writer;
    private final SetupGate gate;
    private final Clock clock;
    private final Map<String, Loaded> cache = new ConcurrentHashMap<>();
    private final Map<UUID, AtomicLong> unrecorded = new ConcurrentHashMap<>();

    /** A label in preview that applies to a step. */
    public record Applied(UUID id, ToolLabel label, LabelRiskTier riskTier, String protocol, String owner,
                          String key) {
    }

    private record Loaded(List<IntentLabelPreviewEntity> running, long loadedAt) {
    }

    @Autowired
    public LabelPreviews(IntentLabelPreviewRepository previews, IntentPreviewStepRepository steps,
                         IntentLabelDraftRepository drafts, ToolLabelCatalog catalog,
                         CapabilityRegistryService registry,
                         @Qualifier(SetupExecutors.PREVIEW_STEP_EXECUTOR) Executor writer, SetupGate gate) {
        this(previews, steps, drafts, catalog, registry, writer, gate, Clock.systemUTC());
    }

    LabelPreviews(IntentLabelPreviewRepository previews, IntentPreviewStepRepository steps,
                  IntentLabelDraftRepository drafts, ToolLabelCatalog catalog, CapabilityRegistryService registry,
                  Executor writer, SetupGate gate, Clock clock) {
        this.previews = previews;
        this.steps = steps;
        this.drafts = drafts;
        this.catalog = catalog;
        this.registry = registry;
        this.writer = writer;
        this.gate = gate;
        this.clock = clock;
    }

    // ── Which preview applies to a step ─────────────────────────────────────────────────────────────────────────

    /**
     * The label in preview for this step's tool, skill, prompt or resource (by the template it was read through, for
     * a resource: build order step 85), if one applies now; empty when none applies. Throws when the previews can't be
     * read (the caller previews nothing then).
     */
    public Optional<Applied> forHop(Hop hop, String tenant) {
        if (hop == null || tenant == null || tenant.isBlank()) {
            return Optional.empty();
        }
        CapabilityType type = ToolLabelCatalog.labelType(hop.capabilityType(), hop.originalName());
        if (type == null) {
            return Optional.empty();
        }
        List<IntentLabelPreviewEntity> running = running(tenant);
        if (running.isEmpty()) {
            return Optional.empty();
        }
        String owner = hop.serverName();
        String key = hop.originalName();
        if ((owner == null || key == null) && registry != null && hop.publicName() != null) {
            // Not matched to its server yet: the registration the registry gives the name now (as labels are read).
            Optional<CapabilityDescriptor> d = registry.lookupByPublicName(hop.publicName());
            String registered = d.map(c -> ToolLabelCatalog.registeredKey(hop.capabilityType(), c)).orElse(null);
            if (d.isPresent() && d.get().getServerConfigName() != null && registered != null) {
                owner = d.get().getServerConfigName();
                key = registered;
                type = ToolLabelCatalog.labelType(hop.capabilityType(), registered);
            }
        }
        if (owner == null || key == null) {
            return Optional.empty();
        }
        LocalDateTime now = LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
        for (IntentLabelPreviewEntity p : running) {
            if (!type.name().equals(p.getKind()) || !owner.equals(p.getOwnerName()) || !key.equals(p.getUpstreamKey())
                    || !now.isBefore(p.getEndsAt())) {
                continue;
            }
            String address = catalog.addressOf(tenant, p.getProtocol(), p.getOwnerName());
            if (address == null || !address.equals(p.getEndpointS256())) {
                continue; // the server or agent is somewhere else now: the draft wasn't written for it
            }
            try {
                return Optional.of(applied(p));
            } catch (IllegalArgumentException e) {
                continue; // a preview that can't be read previews nothing
            }
        }
        return Optional.empty();
    }

    /** The preview as the step's checks read it. */
    static Applied applied(IntentLabelPreviewEntity p) {
        CapabilityType type = CapabilityType.valueOf(p.getKind());
        ToolLabel label = LabelStore.withStoredInputs(new ToolLabel(type, p.getPublishedName() != null
                ? p.getPublishedName() : p.getUpstreamKey(), ToolEffect.valueOf(p.getEffect()), p.getTargetArg(),
                p.isTargetIsList(), p.getActionArg(), p.getQuantityArg(), p.getRecipientArg(), p.isOutsideContent(),
                null), p.getInputRoles());
        return new Applied(p.getId(), label, LabelRiskTier.valueOf(p.getRiskTier()), p.getProtocol(),
                p.getOwnerName(), p.getUpstreamKey());
    }

    /** The tenant's running previews whose drafts are still open, read at most every few seconds. */
    List<IntentLabelPreviewEntity> running(String tenant) {
        Loaded held = cache.get(tenant);
        long now = System.nanoTime();
        if (held != null && now - held.loadedAt() < REFRESH_NANOS) {
            return held.running();
        }
        List<IntentLabelPreviewEntity> all = previews.findByWsTenantNameAndStatus(tenant,
                IntentLabelPreviewEntity.RUNNING);
        List<IntentLabelPreviewEntity> open = new ArrayList<>();
        if (!all.isEmpty()) {
            Set<UUID> openDrafts = drafts.findAllById(all.stream().map(IntentLabelPreviewEntity::getDraftId)
                            .collect(Collectors.toSet())).stream()
                    .filter(d -> tenant.equals(d.getWsTenantName()) && IntentLabelDraftEntity.OPEN.equals(d.getStatus()))
                    .map(IntentLabelDraftEntity::getId).collect(Collectors.toSet());
            for (IntentLabelPreviewEntity p : all) {
                if (openDrafts.contains(p.getDraftId()) && p.getEffect() != null) {
                    open.add(p);
                }
            }
        }
        List<IntentLabelPreviewEntity> kept = List.copyOf(open);
        cache.put(tenant, new Loaded(kept, now));
        return kept;
    }

    /** Forgets the tenant's running previews, so the next step reads every change committed so far. */
    public void forget(String tenant) {
        if (tenant != null) {
            cache.remove(tenant);
        }
    }

    // ── Recording ───────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Records one step through a tool whose label is in preview: what decided it and what the preview would have
     * done. Written on its own thread; never throws, and a step it can't queue is counted as unrecorded.
     *
     * @param decided the rules' answer that counted (On) or that On would have given (Watch only); null when that
     *                couldn't be worked out
     * @param would   the preview's decision, or null when its check failed
     */
    public void record(String tenant, UUID previewId, Hop hop, IntentMode mode, String correlationId,
                       String decided, String decidedBy, PolicyEvaluationResult would, boolean failed, long nanos) {
        try {
            String decidedOutcome = decided == null ? IntentPreviewStepEntity.ERROR : outcome(decided);
            String wouldOutcome = failed || would == null ? IntentPreviewStepEntity.ERROR : outcome(would);
            boolean compared = !IntentPreviewStepEntity.ERROR.equals(decidedOutcome)
                    && !IntentPreviewStepEntity.ERROR.equals(wouldOutcome);
            IntentPreviewStepEntity row = IntentPreviewStepEntity.builder()
                    .id(UUID.randomUUID())
                    .wsTenantName(tenant)
                    .previewId(previewId)
                    .at(LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC))
                    .correlationId(cap(correlationId, 128))
                    .runId(hop != null ? hop.runId() : null)
                    .mode(mode.name())
                    .decided(decidedOutcome)
                    .decidedBy(cap(decidedBy, 512))
                    .would(wouldOutcome)
                    .wouldBy(failed || would == null ? null : cap(would.decidedBy(), 512))
                    .wouldReason(failed || would == null ? null : cap(would.getReason(), 1024))
                    .differs(compared && !decidedOutcome.equals(wouldOutcome))
                    .durationUs((int) Math.min(Integer.MAX_VALUE, Math.max(0L, nanos) / 1_000L))
                    .build();
            writer.execute(() -> {
                try {
                    steps.save(row);
                } catch (RuntimeException e) {
                    countUnrecorded(previewId);
                    log.warn("A step of a label in preview couldn't be recorded ({})", e.getClass().getSimpleName());
                }
            });
        } catch (RejectedExecutionException e) {
            countUnrecorded(previewId);
        } catch (RuntimeException e) {
            countUnrecorded(previewId);
            log.warn("A step of a label in preview couldn't be recorded ({})", e.getClass().getSimpleName());
        }
    }

    /** What a decision means for the person: allowed, asked, or blocked (an error blocks, as in On). */
    static String outcome(String decision) {
        if ("ALLOW".equals(decision)) {
            return IntentPreviewStepEntity.ALLOWED;
        }
        if ("REQUIRE_APPROVAL".equals(decision)) {
            return IntentPreviewStepEntity.ASKED;
        }
        return IntentPreviewStepEntity.BLOCKED;
    }

    static String outcome(PolicyEvaluationResult r) {
        if (r.isAllowed()) {
            return IntentPreviewStepEntity.ALLOWED;
        }
        if (r.isApprovalRequired()) {
            return IntentPreviewStepEntity.ASKED;
        }
        return IntentPreviewStepEntity.BLOCKED;
    }

    private void countUnrecorded(UUID previewId) {
        if (previewId != null) {
            unrecorded.computeIfAbsent(previewId, k -> new AtomicLong()).incrementAndGet();
        }
    }

    /** Steps of this preview that couldn't be recorded since the gateway started. */
    long unrecorded(UUID previewId) {
        AtomicLong n = unrecorded.get(previewId);
        return n == null ? 0 : n.get();
    }

    // ── Ending ──────────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Ends previews past their time, and previews whose draft closed (it was approved, rejected, reviewed another way,
     * drafted again for a newer version, or its tool isn't listed any more), with why. Writes only where setup writes
     * are on.
     */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.setup.preview-sweep-ms:60000}",
            initialDelayString = "${ws.gateway.intent.setup.preview-sweep-ms:60000}")
    public void sweep() {
        if (gate == null || !gate.isOpen()) {
            return;
        }
        try {
            sweep(clock.instant());
        } catch (RuntimeException e) {
            log.warn("Labels in preview couldn't be checked for their end ({})", e.getClass().getSimpleName());
        }
    }

    int sweep(Instant now) {
        LocalDateTime at = LocalDateTime.ofInstant(now, ZoneOffset.UTC);
        int ended = 0;
        List<IntentLabelPreviewEntity> all = previews.findByStatus(IntentLabelPreviewEntity.RUNNING);
        if (all.isEmpty()) {
            return 0;
        }
        Map<UUID, IntentLabelDraftEntity> byId = new HashMap<>();
        for (IntentLabelDraftEntity d : drafts.findAllById(all.stream().map(IntentLabelPreviewEntity::getDraftId)
                .collect(Collectors.toSet()))) {
            byId.put(d.getId(), d);
        }
        for (IntentLabelPreviewEntity p : all) {
            IntentLabelDraftEntity d = byId.get(p.getDraftId());
            String why = null;
            if (d == null || !p.getWsTenantName().equals(d.getWsTenantName())) {
                why = SetupService.NOT_LISTED;
            } else if (!IntentLabelDraftEntity.OPEN.equals(d.getStatus())) {
                why = d.getClosedWhy() != null ? d.getClosedWhy() : SetupService.REVIEWED;
            } else if (!at.isBefore(p.getEndsAt())) {
                why = IntentLabelPreviewEntity.EXPIRED;
            }
            if (why != null) {
                endRow(p, why, null, at);
                previews.save(p);
                forget(p.getWsTenantName());
                ended++;
                log.info("A label in preview for {} '{}' of '{}' ended ({})", p.getKind().toLowerCase(),
                        p.getUpstreamKey(), p.getOwnerName(), why);
            }
        }
        return ended;
    }

    /** Marks a preview ended; the caller saves it. */
    static void endRow(IntentLabelPreviewEntity p, String why, String by, LocalDateTime at) {
        p.setStatus(IntentLabelPreviewEntity.ENDED);
        p.setOpenSlot(null);
        p.setEndedAt(at);
        p.setEndedWhy(why);
        p.setEndedBy(by);
    }

    // ── What the page shows ─────────────────────────────────────────────────────────────────────────────────────

    /** The tenant's running previews, and the ones that ended in the last 30 days, newest first. */
    public Map<String, Object> list(String tenant) {
        LocalDateTime now = LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
        List<Map<String, Object>> running = new ArrayList<>();
        for (IntentLabelPreviewEntity p : previews.findByWsTenantNameAndStatus(tenant,
                IntentLabelPreviewEntity.RUNNING)) {
            running.add(summary(tenant, p, now));
        }
        running.sort((a, b) -> String.valueOf(b.get("startedAt")).compareTo(String.valueOf(a.get("startedAt"))));
        List<Map<String, Object>> ended = new ArrayList<>();
        for (IntentLabelPreviewEntity p : previews.findByWsTenantNameAndStatusAndEndedAtAfterOrderByEndedAtDesc(tenant,
                IntentLabelPreviewEntity.ENDED, now.minusDays(ENDED_LISTED_DAYS))) {
            ended.add(summary(tenant, p, now));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("running", running);
        out.put("ended", ended);
        out.put("maxRunning", MAX_RUNNING);
        out.put("note", NOTE);
        return out;
    }

    /** One preview, with its counts and the newest steps where it would have gone another way. */
    public Optional<Map<String, Object>> view(String tenant, UUID id) {
        Optional<IntentLabelPreviewEntity> p = previews.findByIdAndWsTenantName(id, tenant);
        if (p.isEmpty()) {
            return Optional.empty();
        }
        LocalDateTime now = LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
        Map<String, Object> out = summary(tenant, p.get(), now);
        List<Map<String, Object>> differing = new ArrayList<>();
        for (IntentPreviewStepEntity s : steps.findTop20ByWsTenantNameAndPreviewIdAndDiffersOrderByAtDesc(tenant, id,
                true)) {
            differing.add(step(s));
        }
        out.put("differing", differing);
        return Optional.of(out);
    }

    /** The running preview of a draft, with its counts, or null. */
    public Map<String, Object> forDraft(String tenant, UUID draftId) {
        return previews.findFirstByWsTenantNameAndDraftIdAndStatus(tenant, draftId, IntentLabelPreviewEntity.RUNNING)
                .map(p -> summary(tenant, p, LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC)))
                .orElse(null);
    }

    /** For the run reports: what labels in preview would have done with these steps, by correlation id. */
    public Map<String, List<Map<String, Object>>> byCorrelation(String tenant, Collection<String> correlationIds) {
        Map<String, List<Map<String, Object>>> out = new HashMap<>();
        if (tenant == null || correlationIds == null || correlationIds.isEmpty()) {
            return out;
        }
        List<String> ids = correlationIds.stream().filter(c -> c != null && !c.isBlank()).distinct().toList();
        if (ids.isEmpty()) {
            return out;
        }
        Map<UUID, IntentLabelPreviewEntity> named = new HashMap<>();
        for (IntentPreviewStepEntity s : steps.findByWsTenantNameAndCorrelationIdIn(tenant, ids)) {
            IntentLabelPreviewEntity p = named.computeIfAbsent(s.getPreviewId(),
                    k -> previews.findByIdAndWsTenantName(k, tenant).orElse(null));
            Map<String, Object> row = step(s);
            row.put("preview", s.getPreviewId().toString());
            row.put("tool", p == null ? null : p.getPublishedName() != null ? p.getPublishedName() : p.getUpstreamKey());
            out.computeIfAbsent(s.getCorrelationId(), k -> new ArrayList<>()).add(row);
        }
        return out;
    }

    /** The reason recorded for a step with no valid request: no label could have changed how it went. */
    public static final String NO_VALID_REQUEST = "The step had no valid request, so no label could change how it "
            + "went.";

    static final String NOTE = "A label in preview decides nothing: the label in force, or none, still decides every "
            + "step. What the label in preview would have done is only recorded, in On and in Watch only (in Watch only "
            + "both answers are what On would have done), never in Off.";

    private Map<String, Object> summary(String tenant, IntentLabelPreviewEntity p, LocalDateTime now) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", p.getId().toString());
        out.put("draft", p.getDraftId().toString());
        out.put("protocol", p.getProtocol());
        out.put("server", p.getOwnerName());
        out.put("kind", p.getKind());
        out.put("name", p.getUpstreamKey());
        out.put("publishedName", p.getPublishedName());
        Map<String, Object> label = new LinkedHashMap<>();
        label.put("effect", p.getEffect());
        label.put("targetArg", p.getTargetArg());
        label.put("targetIsList", p.isTargetIsList());
        label.put("actionArg", p.getActionArg());
        label.put("quantityArg", p.getQuantityArg());
        label.put("recipientArg", p.getRecipientArg());
        label.put("outsideContent", p.isOutsideContent());
        label.put("riskTier", p.getRiskTier());
        out.put("label", label);
        out.put("edited", p.isEdited());
        boolean running = IntentLabelPreviewEntity.RUNNING.equals(p.getStatus()) && now.isBefore(p.getEndsAt());
        out.put("status", running ? "RUNNING" : "ENDED");
        out.put("startedAt", instant(p.getStartedAt()));
        out.put("startedBy", p.getStartedBy());
        out.put("endsAt", instant(p.getEndsAt()));
        out.put("endedAt", instant(p.getEndedAt()));
        out.put("endedWhy", p.getEndedWhy() != null ? p.getEndedWhy()
                : running ? null : IntentLabelPreviewEntity.EXPIRED);
        out.put("endedBy", p.getEndedBy());
        out.put("counts", counts(tenant, p.getId()));
        return out;
    }

    /**
     * Steps decided, and what the preview would have done, by allowed, asked and blocked. A step where either side
     * couldn't be worked out is counted once, as a failed check, and in neither tally, so both tallies cover the same
     * steps.
     */
    Map<String, Object> counts(String tenant, UUID id) {
        long total = 0;
        long differ = 0;
        long failed = 0;
        Map<String, Long> decided = zero();
        Map<String, Long> would = zero();
        for (Object[] row : steps.tally(tenant, id)) {
            String d = (String) row[0];
            String w = (String) row[1];
            long n = ((Number) row[2]).longValue();
            total += n;
            if (IntentPreviewStepEntity.ERROR.equals(d) || IntentPreviewStepEntity.ERROR.equals(w)) {
                failed += n;
                continue;
            }
            decided.merge(key(d), n, Long::sum);
            would.merge(key(w), n, Long::sum);
            if (!d.equals(w)) {
                differ += n;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("steps", total);
        out.put("decided", decided);
        out.put("wouldHave", would);
        out.put("differ", differ);
        out.put("failedChecks", failed);
        out.put("notRecorded", unrecorded(id));
        return out;
    }

    private static Map<String, Long> zero() {
        Map<String, Long> m = new LinkedHashMap<>();
        m.put("allowed", 0L);
        m.put("asked", 0L);
        m.put("blocked", 0L);
        return m;
    }

    private static String key(String outcome) {
        return switch (outcome) {
            case IntentPreviewStepEntity.ALLOWED -> "allowed";
            case IntentPreviewStepEntity.ASKED -> "asked";
            default -> "blocked";
        };
    }

    private static Map<String, Object> step(IntentPreviewStepEntity s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("at", instant(s.getAt()));
        out.put("runId", s.getRunId() == null ? null : s.getRunId().toString());
        out.put("correlationId", s.getCorrelationId());
        out.put("mode", s.getMode());
        out.put("decided", s.getDecided().toLowerCase());
        out.put("would", s.getWould().toLowerCase());
        out.put("wouldReason", s.getWouldReason());
        out.put("differs", s.isDiffers());
        return out;
    }

    private static String instant(LocalDateTime utc) {
        return utc == null ? null : utc.toInstant(ZoneOffset.UTC).toString();
    }

    private static String cap(String s, int max) {
        return s != null && s.length() > max ? s.substring(0, max) : s;
    }
}
