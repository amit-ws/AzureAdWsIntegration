package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyDto;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
@Slf4j
public class PolicyService {

    /**
     * Stage-2 baseline lineage guardrails (LD-3): deny any call whose delegation root or acting agent is
     * unverified. Expressed only in {@code act_chain} attributes the gateway already populates before PDP,
     * so they gate with no new plumbing. Seeded per tenant with {@code source=DEFAULT}; a matching forbid
     * short-circuits over any permit, so an unverified lineage is denied even under a broad allow policy.
     */
    private static final List<DefaultPolicy> DEFAULT_LINEAGE_POLICIES = List.of(
            new DefaultPolicy("deny-unverified-root",
                    "forbid(principal, action, resource) when { context.rootVerified == false };",
                    "Baseline lineage guardrail: deny any call whose delegation root (the human/NHI the agent "
                            + "acts on behalf of) is not a verified identity."),
            new DefaultPolicy("deny-unverified-actor",
                    "forbid(principal, action, resource) when { context.actorVerified == false };",
                    "Baseline lineage guardrail: deny any call whose acting agent is not a verified, "
                            + "registered identity."));

    private final GatewayPolicyRepository repository;
    private final CedarPolicyEngine cedarEngine;
    private final GatewayAuditService auditService;
    private final boolean seedDefaultLineage;

    /** The gateway's own intent rules (piece 12). Required: set by Spring; tests that build this class may leave it. */
    private volatile IntentRuleSet intentRules;

    /** E1, switching on a policy that fails the read check. */
    static final String E1 = "This policy has parts the gateway can't read, so it can't be switched on until they're fixed.";
    /** E2, any other save that leaves such a policy switched on. */
    static final String E2 = "This policy has parts the gateway can't read. Fix them, or switch the policy off first.";
    /** The row note for a stored policy that fails the read check and that the engine reads as a permit (D25). */
    public static final String NOTE_NOT_APPLIED = "This policy has parts the gateway can't read, so it isn't applied "
            + "until it's fixed.";
    /** The row note for a switched-on one the engine reads as a forbid: it keeps blocking as it does today (D25). */
    public static final String NOTE_STILL_BLOCKS = "This policy has parts the gateway can't read. It still applies as "
            + "it's read today; fix it before you change it.";
    /** The row note for a switched-off one: it applies to nothing, and can't be switched on until it's fixed (E1). */
    public static final String NOTE_OFF = "This policy has parts the gateway can't read. Fix them before you switch it "
            + "on.";

    /** Optional name sources for the read check: the tenant's custom attributes, and values worked out per request. */
    private volatile CustomAttributeService customAttributes;
    private volatile List<PolicyValueNames> valueNames = List.of();

    /** Stored rows already logged as unreadable (L1), by id, with the text that was logged. */
    private final Map<UUID, String> unreadableLogged = new java.util.concurrent.ConcurrentHashMap<>();

    public PolicyService(GatewayPolicyRepository repository,
                         CedarPolicyEngine cedarEngine,
                         GatewayAuditService auditService,
                         @Value("${ws.gateway.policy.seed-default-lineage:true}") boolean seedDefaultLineage) {
        this.repository = repository;
        this.cedarEngine = cedarEngine;
        this.auditService = auditService;
        this.seedDefaultLineage = seedDefaultLineage;
    }

    @Autowired
    public void setIntentRuleSet(IntentRuleSet intentRules) {
        this.intentRules = intentRules;
    }

    /** The tenant's own attribute names for the read check. Optional: without it, the gateway's own names only. */
    @Autowired(required = false)
    public void setCustomAttributeService(CustomAttributeService customAttributes) {
        this.customAttributes = customAttributes;
    }

    /** Values the gateway works out for each step of a person's request, which policies may read. Optional. */
    @Autowired(required = false)
    public void setPolicyValueNames(List<PolicyValueNames> valueNames) {
        this.valueNames = valueNames == null ? List.of() : List.copyOf(valueNames);
    }

    /** The names a policy of {@code tenant} may read besides the built-in ones, and its switched-off attributes. */
    PolicyReadCheck.Names namesFor(String tenant) {
        Set<String> context = new HashSet<>();
        for (PolicyValueNames v : valueNames) {
            context.addAll(v.names());
        }
        Set<String> off = Set.of();
        CustomAttributeService attributes = customAttributes;
        if (attributes != null && tenant != null && !tenant.isBlank()) {
            PolicyReadCheck.Names own = attributes.namesForTenant(tenant);
            context.addAll(own.context());
            off = own.switchedOff();
        }
        return new PolicyReadCheck.Names(context, off);
    }

    /** The read check of a text written for {@code tenant}. */
    public List<PolicyReadCheck.Problem> readCheck(String text, String tenant) {
        return PolicyReadCheck.check(text, namesFor(tenant));
    }

    /** Read-check results for stored rows, each against its own tenant's names, worked out once per tenant. */
    public final class RowChecks {
        private final Map<String, PolicyReadCheck.Names> byTenant = new HashMap<>();

        private RowChecks() {
        }

        public List<PolicyReadCheck.Problem> problems(GatewayPolicyEntity p) {
            String tenant = p.getWsTenantName() == null ? "" : p.getWsTenantName();
            PolicyReadCheck.Names names = byTenant.computeIfAbsent(tenant, t -> namesFor(t.isEmpty() ? null : t));
            return PolicyReadCheck.check(p.getPolicyText(), names);
        }
    }

    public RowChecks rowChecks() {
        return new RowChecks();
    }

    /** True when the engine reads the text as a permit, or can't read it at all (it then grants nothing anyway). */
    static boolean readsAsPermit(String text) {
        CedarPolicyEngine.Reading reading = CedarPolicyEngine.readForCheck(text);
        return reading == null || "permit".equals(reading.effect());
    }

    /** True when the text names a value worked out from the person's request (the note on test and check answers). */
    public boolean namesRequestValues(String text) {
        Set<String> names = new HashSet<>();
        for (PolicyValueNames v : valueNames) {
            names.addAll(v.names());
        }
        return PolicyReadCheck.namesAnyOf(text, names);
    }

    /** The effect as the engine reads the text (D26): PERMIT or FORBID, never a stored or sent value. */
    public static String effectOf(String text) {
        return readsAsPermit(text) ? "PERMIT" : "FORBID";
    }

    /** The row note for a stored policy that fails the read check (D25): by its state, then how the engine reads it. */
    public static String rowNote(GatewayPolicyEntity p) {
        if (!Boolean.TRUE.equals(p.getEnabled())) {
            return NOTE_OFF;
        }
        return readsAsPermit(p.getPolicyText()) ? NOTE_NOT_APPLIED : NOTE_STILL_BLOCKS;
    }

    /**
     * D25: a stored row that fails the read check and that the engine reads as a permit is left out, so it grants
     * nothing until it is fixed. A failing row the engine reads as a forbid keeps today's reading: leaving it out would
     * remove a block.
     */
    private static List<GatewayPolicyEntity> applicable(List<GatewayPolicyEntity> rows, RowChecks checks) {
        List<GatewayPolicyEntity> kept = new ArrayList<>(rows.size());
        for (GatewayPolicyEntity p : rows) {
            if (checks.problems(p).isEmpty() || !readsAsPermit(p.getPolicyText())) {
                kept.add(p);
            }
        }
        return kept;
    }

    /**
     * L1: names each stored row that fails the read check, once per text and state, in the form that says what the
     * gateway does with it. Every row at startup, enabled or not; later reloads only for a row whose text or state
     * changed.
     */
    private void logUnreadable(List<GatewayPolicyEntity> rows, RowChecks checks) {
        for (GatewayPolicyEntity p : rows) {
            if (p.getId() == null || p.getPolicyText() == null) {
                continue;
            }
            List<PolicyReadCheck.Problem> problems = checks.problems(p);
            if (problems.isEmpty()) {
                unreadableLogged.remove(p.getId());
                continue;
            }
            boolean on = Boolean.TRUE.equals(p.getEnabled());
            String seen = (on ? "on|" : "off|") + p.getPolicyText();
            if (seen.equals(unreadableLogged.put(p.getId(), seen))) {
                continue;
            }
            StringBuilder all = new StringBuilder();
            for (PolicyReadCheck.Problem problem : problems) {
                all.append(all.isEmpty() ? "" : " ").append(problem.message());
            }
            if (!on) {
                log.warn("Policy '{}' (tenant '{}') has parts the gateway can't read: {} The policy is switched off "
                        + "and can't be switched on until it's fixed.", oneLine(p.getPolicyName()), p.getWsTenantName(),
                        oneLine(all.toString()));
            } else if (readsAsPermit(p.getPolicyText())) {
                log.warn("Policy '{}' (tenant '{}') has parts the gateway can't read: {} The policy isn't applied until "
                        + "it's fixed.", oneLine(p.getPolicyName()), p.getWsTenantName(), oneLine(all.toString()));
            } else {
                log.warn("Policy '{}' (tenant '{}') has parts the gateway can't read: {} The policy still blocks as "
                        + "it's read today and must be fixed before it is changed.", oneLine(p.getPolicyName()),
                        p.getWsTenantName(), oneLine(all.toString()));
            }
        }
    }

    /** The same policy text, ignoring the spaces and line breaks around it. */
    private static boolean sameText(String a, String b) {
        return a != null && b != null && a.strip().equals(b.strip());
    }

    /** Line breaks in an admin's text never start a new log line. */
    private static String oneLine(String text) {
        return text == null ? null : text.replaceAll("[\\r\\n\\t]+", " ");
    }

    /**
     * What the engine compiles for one tenant ({@code null}: the fallback set), in two views. {@code withoutIntent}:
     * the stored rows, minus any that claim an intent rule's name or id, in priority order. {@code full}: the same rows
     * plus the gateway's own intent rules, in priority order (the intent rules first among equal priorities), so the
     * stored rows keep their order in both. Every compile path goes through here.
     */
    private CedarPolicyEngine.EngineRows forEngine(List<GatewayPolicyEntity> stored, String tenant) {
        IntentRuleSet r = intentRules;
        List<GatewayPolicyEntity> own = r != null ? r.compiledRows(tenant) : List.of();
        if (r != null && own.size() != r.size()) {
            // Never compile the view with intent without all its rules: the facts would decide nothing.
            throw new IllegalStateException("The intent rules weren't all added for tenant '" + tenant + "'");
        }
        List<GatewayPolicyEntity> kept = new ArrayList<>(stored.size());
        for (GatewayPolicyEntity p : stored) {
            if (IntentRuleSet.claimsIntentId(p)) {
                log.warn("Policy '{}' (tenant '{}') uses a name or id reserved for the gateway's own intent rules, "
                        + "so it isn't applied", p.getPolicyName(), p.getWsTenantName());
            } else {
                kept.add(p);
            }
        }
        kept = applicable(kept, rowChecks());
        Comparator<GatewayPolicyEntity> byPriority =
                Comparator.comparingInt(p -> p.getPriority() == null ? 100 : p.getPriority());
        List<GatewayPolicyEntity> full = new ArrayList<>(own);
        full.addAll(kept);
        full.sort(byPriority); // stable
        kept.sort(byPriority); // stable: the stored rows' order in full
        return new CedarPolicyEngine.EngineRows(full, kept);
    }

    /**
     * The stored rows a dry run decides by: without any that claim an intent rule's name or id (no intent facts to
     * decide by), and, as live, without a failing row the engine reads as a permit (D25).
     */
    private List<GatewayPolicyEntity> withoutIntentClaims(List<GatewayPolicyEntity> stored) {
        return applicable(stored.stream().filter(p -> !IntentRuleSet.claimsIntentId(p)).toList(), rowChecks());
    }

    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void onStartup() {
        // Wire the engine's lazy-load hook so a tenant first seen at request time gets its slot populated
        // (and its baseline guardrails seeded) without a restart.
        cedarEngine.setTenantLoader(this::loadEnabledForTenant);

        if (seedDefaultLineage) {
            List<String> tenants = repository.findDistinctWsTenantName();
            int totalSeeded = 0;
            for (String tenant : tenants) {
                totalSeeded += seedDefaultLineagePolicies(tenant);
            }
            if (totalSeeded > 0) {
 log.info("Seeded {} default lineage policy(ies) across {} tenant(s)", totalSeeded, tenants.size());
            }
        }
        long count = repository.count();
        if (count == 0) {
 log.info("No policies in DB — use the LLM chatbot or REST API to create policies");
        }
        backfillPrincipals(); // populate the principal read-model for any pre-existing rows
        reloadEngine();
    }

    /**
     * Engine lazy-load hook (invoked on the first evaluation for an unseen tenant): idempotently seed the
     * tenant's baseline guardrails, then return its enabled policies. Keeps a brand-new tenant from silently
     * running with zero guardrails — and, crucially, from falling through to another tenant's policies.
     */
    private CedarPolicyEngine.EngineRows loadEnabledForTenant(String tenant) {
        if (seedDefaultLineage) {
            seedDefaultLineagePolicies(tenant);
        }
        return forEngine(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(tenant), tenant);
    }

    /**
     * Idempotently install the baseline lineage guardrails for one tenant (LD-3). Skips any policy already
     * present for that tenant (unique by {@code policy_name, ws_tenant_name}), so it is safe on every restart.
     * The tenant is stamped explicitly, so it works at startup when {@code TenantContext} is null (the
     * tenant listener does not overwrite an already-set value). Returns the number of policies inserted.
     */
    @Transactional
    public int seedDefaultLineagePolicies(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            return 0;
        }
        int seeded = 0;
        for (DefaultPolicy dp : DEFAULT_LINEAGE_POLICIES) {
            if (repository.findByPolicyNameAndWsTenantName(dp.name(), tenant).isPresent()) {
                continue; // already present for this tenant — idempotent
            }
            CedarPolicyEngine.PolicyPrincipal principal = cedarEngine.extractPrincipal(dp.text());
            repository.save(GatewayPolicyEntity.builder()
                    .policyName(dp.name())
                    .description(dp.description())
                    .cedarPolicyId(dp.name())
                    .policyText(dp.text())
                    .effect("FORBID")
                    .enabled(true)
                    .priority(10) // low number = evaluated early; guardrails before allow policies
                    .source("DEFAULT")
                    .principalKind(principal.kind()) // ANY — these guardrails apply to every agent
                    .principalId(principal.id())
                    .createdBy("system")
                    .wsTenantName(tenant)
                    .build());
            seeded++;
 log.info("Seeded default lineage policy '{}' for tenant '{}'", dp.name(), tenant);
        }
        return seeded;
    }

    private record DefaultPolicy(String name, String text, String description) {}

    /**
     * The tenant's stored policies. The gateway's own intent rules are never listed here, in any state, so this list
     * never says which state a tenant is in.
     */
    public List<GatewayPolicyEntity> getAllPolicies() {
        return new ArrayList<>(repository.findAllByWsTenantName(TenantContext.get()));
    }

    /**
     * The policies that govern one agent, for the admin "what policies does agent X have?" view. Answered from
     * the indexed principal read-model, not a Cedar-text scan. Union of:
     * <ul>
     *   <li>policies that name the agent directly — {@code principal == Agent::"X"} (kind AGENT); and</li>
     *   <li>tenant-wide policies that apply to <em>every</em> agent — the baseline guardrails / wildcards
     *       (kind ANY) and type-scoped policies (kind AGENT_TYPE, e.g. {@code principal is Agent}).</li>
     * </ul>
     * Group-scoped policies (kind AGENT_GROUP) are intentionally excluded: an agent's group membership rides on
     * the delegated token at request time and is not stored on the agent, so it cannot be resolved here without
     * risking false attribution. Deduped by id, ordered by priority then name — the same order the PDP evaluates.
     * (This is a read-model for admin visibility only; enforcement still runs over {@code policy_text}.)
     */
    public List<GatewayPolicyEntity> getPoliciesForAgent(String agentName) {
        String tenant = TenantContext.get();
        if (agentName == null || agentName.isBlank()) {
            return getAllPolicies();
        }
        Map<UUID, GatewayPolicyEntity> merged = new LinkedHashMap<>();
        for (GatewayPolicyEntity p : repository
                .findByWsTenantNameAndPrincipalKindAndPrincipalId(tenant, "AGENT", agentName)) {
            merged.put(p.getId(), p);
        }
        for (GatewayPolicyEntity p : repository
                .findByWsTenantNameAndPrincipalKindIn(tenant, List.of("ANY", "AGENT_TYPE"))) {
            merged.putIfAbsent(p.getId(), p);
        }
        return merged.values().stream()
                .sorted(Comparator
                        .comparingInt((GatewayPolicyEntity p) -> p.getPriority() == null ? 100 : p.getPriority())
                        .thenComparing(p -> p.getPolicyName() == null ? "" : p.getPolicyName()))
                .toList();
    }

    /**
     * One-time backfill of the principal read-model for rows saved before the columns existed
     * ({@code principalKind == null}). Idempotent — only null rows are touched, recomputed from the same
     * {@code policy_text} the PDP enforces. New create/update/seed paths populate the columns inline, so after
     * one pass this becomes a no-op. Runs at startup alongside guardrail seeding.
     */
    @Transactional
    public int backfillPrincipals() {
        List<GatewayPolicyEntity> stale = repository.findByPrincipalKindIsNull();
        for (GatewayPolicyEntity p : stale) {
            CedarPolicyEngine.PolicyPrincipal principal = cedarEngine.extractPrincipal(p.getPolicyText());
            p.setPrincipalKind(principal.kind());
            p.setPrincipalId(principal.id());
            repository.save(p);
        }
        if (!stale.isEmpty()) {
 log.info("Backfilled principal read-model for {} policy(ies)", stale.size());
        }
        return stale.size();
    }

    public Optional<GatewayPolicyEntity> getById(UUID id) {
        return repository.findByIdAndWsTenantName(id, TenantContext.get());
    }

    /**
     * Author-time dry-run: evaluate {@code req} against the current tenant's enabled policies, optionally plus
     * an unsaved {@code draftPolicyText}, without persisting anything. Powers the "Test a policy" panel. The gateway's
     * own intent rules aren't part of it: they decide each live step from the person's request, which a test step
     * doesn't have.
     */
    public PolicyEvaluationResult testDecision(PolicyEvaluationRequest req, String draftPolicyText) {
        String tenant = TenantContext.get();
        List<GatewayPolicyEntity> policies = new ArrayList<>(withoutIntentClaims(
                repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(tenant)));
        if (draftPolicyText != null && !draftPolicyText.isBlank()) {
            // Insert the unsaved draft at the front (lowest priority number = evaluated first) so the author
            // sees its effect layered over the saved set.
            policies.add(0, GatewayPolicyEntity.builder()
                    .policyName("__draft__")
                    .policyText(draftPolicyText)
                    .effect(effectOf(draftPolicyText))
                    .enabled(true)
                    .priority(0)
                    .wsTenantName(tenant)
                    .build());
        }
        return cedarEngine.evaluateEntities(policies, req, Instant.now());
    }

    /** True when a policy is a system-seeded guardrail (read-only — must not be edited/deleted by tenants). */
    private static boolean isProtected(GatewayPolicyEntity p) {
        return p != null && "DEFAULT".equalsIgnoreCase(p.getSource());
    }

    private static final java.util.regex.Pattern CEDAR_ID = java.util.regex.Pattern.compile("@id\\(\"([^\"]+)\"\\)");

    /** The Cedar {@code @id} annotation in the policy text — the policy's canonical identity — or null. */
    private static String extractCedarId(String text) {
        if (text == null) return null;
        java.util.regex.Matcher m = CEDAR_ID.matcher(text);
        return m.find() ? m.group(1) : null;
    }

    /**
     * Every id a policy text could be known by: each {@code @id} anywhere in it (comments included) and the id the
     * engine would report it by (its {@code @id} once comments are stripped, else the name). Checked against the
     * reserved prefix, so a decoy {@code @id} in a comment can't hide the real one.
     */
    private static String[] idsIn(String text, String name) {
        List<String> ids = new ArrayList<>();
        if (text != null) {
            java.util.regex.Matcher m = CEDAR_ID.matcher(text);
            while (m.find()) {
                ids.add(m.group(1));
            }
            ids.add(CedarPolicyEngine.reportedId(text, name));
        }
        return ids.toArray(String[]::new);
    }

    /** Existing policy (this tenant) that already uses the given Cedar {@code @id}, if any — for duplicate detection. */
    public Optional<GatewayPolicyEntity> findByCedarId(String cedarId) {
        if (cedarId == null || cedarId.isBlank()) {
            return Optional.empty();
        }
        return repository.findByCedarPolicyIdAndWsTenantName(cedarId, TenantContext.get());
    }

    /**
     * Baseline decision for {@code req} against the tenant's saved policies EXCLUDING the policy being authored
     * (matched by {@code excludeCedarId}) and WITHOUT the draft — so a caller can compare "with vs without" the
     * draft to detect that it overrides, or is redundant with, an existing policy.
     */
    public PolicyEvaluationResult testBaseline(PolicyEvaluationRequest req, String excludeCedarId) {
        String tenant = TenantContext.get();
        List<GatewayPolicyEntity> policies = withoutIntentClaims(repository
                .findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(tenant)).stream()
                .filter(p -> excludeCedarId == null || !excludeCedarId.equals(p.getCedarPolicyId()))
                .toList();
        return cedarEngine.evaluateEntities(policies, req, Instant.now());
    }

    @Transactional
    public PolicyCreationResult createPolicy(PolicyDto dto) {
        String validationError = cedarEngine.validatePolicy(dto.getPolicyText());
        if (validationError != null) {
            return PolicyCreationResult.error("Invalid Cedar policy syntax: " + validationError);
        }
        String reserved = reservedNameError(dto.getPolicyName(), dto.getCedarPolicyId());
        if (reserved == null) {
            reserved = reservedNameError(idsIn(dto.getPolicyText(), dto.getPolicyName()));
        }
        if (reserved != null) {
            return PolicyCreationResult.error(reserved);
        }

        String tenant = TenantContext.get();
        List<PolicyReadCheck.Problem> problems = readCheck(dto.getPolicyText(), tenant);
        if (!problems.isEmpty()) {
            return refused(dto.getPolicyText(), PolicyReadCheck.firstMessage(problems), problems);
        }
        if (repository.findByPolicyNameAndWsTenantName(dto.getPolicyName(), tenant).isPresent()) {
            return PolicyCreationResult.error("Policy with name '" + dto.getPolicyName() + "' already exists");
        }

        // The Cedar @id is the policy's canonical identity — take it from the text, and enforce it unique so
        // audit ("which policy decided this") is never ambiguous. Fall back to a name slug when there's no @id.
        String cedarId = extractCedarId(dto.getPolicyText());
        if (cedarId == null || cedarId.isBlank()) {
            cedarId = dto.getCedarPolicyId();
        }
        if (cedarId == null || cedarId.isBlank()) {
            cedarId = dto.getPolicyName().toLowerCase()
                    .replaceAll("[^a-z0-9]+", "-")
                    .replaceAll("^-|-$", "");
        }
        // The final id too: a name such as "Intent call budget" becomes a reserved id only here.
        String reservedId = reservedNameError(cedarId);
        if (reservedId != null) {
            return PolicyCreationResult.error(reservedId);
        }
        Optional<GatewayPolicyEntity> idClash = repository.findByCedarPolicyIdAndWsTenantName(cedarId, tenant);
        if (idClash.isPresent()) {
            return PolicyCreationResult.error("Policy id '" + cedarId + "' is already used by policy '"
                    + idClash.get().getPolicyName() + "'. Give this policy a unique @id.");
        }

        // Derive the queryable principal read-model from the Cedar text (recomputed on every save, never authored).
        CedarPolicyEngine.PolicyPrincipal principal = cedarEngine.extractPrincipal(dto.getPolicyText());

        GatewayPolicyEntity entity = GatewayPolicyEntity.builder()
                .policyName(dto.getPolicyName())
                .description(dto.getDescription())
                .cedarPolicyId(cedarId)
                .policyText(dto.getPolicyText())
                .effect(effectOf(dto.getPolicyText()))
                .enabled(dto.getEnabled() != null ? dto.getEnabled() : true)
                .priority(dto.getPriority() != null ? dto.getPriority() : 100)
                .tags(dto.getTags())
                .source(dto.getSource() != null ? dto.getSource() : "MANUAL")
                .originalPrompt(dto.getOriginalPrompt())
                .principalKind(principal.kind())
                .principalId(principal.id())
                .createdBy(dto.getCreatedBy() != null ? dto.getCreatedBy() : "admin")
                .wsTenantName(tenant)
                .build();

        GatewayPolicyEntity saved = repository.save(entity);
        reloadEngine();

 log.info("Policy created: {} ({})", saved.getPolicyName(), saved.getEffect());
        Map<String, String> refs = cedarEngine.extractPolicyReferences(saved.getPolicyText());
        auditService.auditPdpPolicyCreated(saved.getPolicyName(), saved.getEffect(),
                saved.getSource() != null ? saved.getSource() : "MANUAL",
                saved.getDescription(), saved.getPolicyText(), saved.getCreatedBy(),
                saved.getTags(), saved.getOriginalPrompt(), refs);
        return PolicyCreationResult.success(saved);
    }

    @Transactional
    public PolicyCreationResult updatePolicy(UUID id, PolicyDto dto) {
        Optional<GatewayPolicyEntity> existing = repository.findByIdAndWsTenantName(id, TenantContext.get());
        if (existing.isEmpty()) {
            return PolicyCreationResult.error("Policy not found: " + id);
        }
        if (isProtected(existing.get())) {
            return PolicyCreationResult.error("This is a system guardrail policy (source=DEFAULT) and is read-only.");
        }

        if (dto.getPolicyText() != null) {
            String validationError = cedarEngine.validatePolicy(dto.getPolicyText());
            if (validationError != null) {
                return PolicyCreationResult.error("Invalid Cedar policy syntax: " + validationError);
            }
        }
        String reserved = reservedNameError(dto.getPolicyName(), dto.getCedarPolicyId());
        if (reserved == null && dto.getPolicyText() != null) {
            reserved = reservedNameError(idsIn(dto.getPolicyText(),
                    dto.getPolicyName() != null ? dto.getPolicyName() : existing.get().getPolicyName()));
        }
        if (reserved != null) {
            return PolicyCreationResult.error(reserved);
        }

        GatewayPolicyEntity entity = existing.get();
        String tenant = TenantContext.get();
        boolean wasOn = Boolean.TRUE.equals(entity.getEnabled());
        boolean onAfter = dto.getEnabled() != null ? dto.getEnabled() : wasOn;
        // A text is new only when it differs from the stored one: the edit form sends the text with every save.
        boolean newText = dto.getPolicyText() != null && !sameText(dto.getPolicyText(), entity.getPolicyText());
        if (newText) {
            List<PolicyReadCheck.Problem> problems = readCheck(dto.getPolicyText(), tenant);
            if (!problems.isEmpty()) {
                return refused(dto.getPolicyText(), PolicyReadCheck.firstMessage(problems), problems);
            }
        } else if (onAfter) {
            // Switching off is never refused; any other save that leaves a failing policy on is (E1, E2).
            List<PolicyReadCheck.Problem> problems = readCheck(entity.getPolicyText(), tenant);
            if (!problems.isEmpty()) {
                return refused(entity.getPolicyText(),
                        (wasOn ? E2 : E1) + " " + PolicyReadCheck.firstMessage(problems), problems);
            }
        }
        if (dto.getPolicyName() != null) entity.setPolicyName(dto.getPolicyName());
        if (dto.getDescription() != null) entity.setDescription(dto.getDescription());
        if (dto.getPolicyText() != null) {
            // Keep the canonical id (@id) unique — reject if the edited text collides with a DIFFERENT policy.
            String newCedarId = extractCedarId(dto.getPolicyText());
            if (newCedarId != null && !newCedarId.isBlank()) {
                Optional<GatewayPolicyEntity> clash =
                        repository.findByCedarPolicyIdAndWsTenantName(newCedarId, TenantContext.get());
                if (clash.isPresent() && !clash.get().getId().equals(id)) {
                    return PolicyCreationResult.error("Policy id '" + newCedarId + "' is already used by policy '"
                            + clash.get().getPolicyName() + "'. Give this policy a unique @id.");
                }
                entity.setCedarPolicyId(newCedarId);
            }
            entity.setPolicyText(dto.getPolicyText());
            entity.setEffect(effectOf(dto.getPolicyText()));
            // The principal scope can change with the text — recompute the read-model so it never drifts.
            CedarPolicyEngine.PolicyPrincipal principal = cedarEngine.extractPrincipal(dto.getPolicyText());
            entity.setPrincipalKind(principal.kind());
            entity.setPrincipalId(principal.id());
        }
        if (dto.getEnabled() != null) entity.setEnabled(dto.getEnabled());
        if (dto.getPriority() != null) entity.setPriority(dto.getPriority());
        if (dto.getTags() != null) entity.setTags(dto.getTags());

        GatewayPolicyEntity saved = repository.save(entity);
        reloadEngine();

 log.info("Policy updated: {}", saved.getPolicyName());
        Map<String, String> refs = cedarEngine.extractPolicyReferences(saved.getPolicyText());
        auditService.auditPdpPolicyUpdated(saved.getPolicyName(), "updated via REST API",
                saved.getDescription(), saved.getPolicyText(), saved.getEffect(),
                saved.getTags(), refs);
        return PolicyCreationResult.success(saved);
    }

    @Transactional
    public boolean deletePolicy(UUID id) {
        Optional<GatewayPolicyEntity> existing = repository.findByIdAndWsTenantName(id, TenantContext.get());
        if (existing.isPresent()) {
            if (isProtected(existing.get())) {
 log.warn("Refused to delete system guardrail policy '{}' (source=DEFAULT)", existing.get().getPolicyName());
                return false;
            }
            String policyName = existing.get().getPolicyName();
            repository.deleteById(id);
            reloadEngine();
 log.info("Policy deleted: {} ({})", policyName, id);
            auditService.auditPdpPolicyDeleted(policyName);
            return true;
        }
        return false;
    }

    /**
     * Switches a stored policy on or off. Switching off always works; switching on a policy that fails the read check
     * is refused (E1). A system guardrail, or another tenant's id, is not found.
     */
    @Transactional
    public ToggleResult toggleEnabled(UUID id) {
        Optional<GatewayPolicyEntity> found = repository.findByIdAndWsTenantName(id, TenantContext.get());
        if (found.isEmpty()) {
            return ToggleResult.notFound();
        }
        GatewayPolicyEntity entity = found.get();
        if (isProtected(entity)) {
            log.warn("Refused to toggle system guardrail policy '{}' (source=DEFAULT)", entity.getPolicyName());
            return ToggleResult.notFound();
        }
        boolean on = Boolean.TRUE.equals(entity.getEnabled());
        if (!on) {
            List<PolicyReadCheck.Problem> problems = readCheck(entity.getPolicyText(), TenantContext.get());
            if (!problems.isEmpty()) {
                String first = PolicyReadCheck.firstMessage(problems);
                auditService.auditPdpPolicyValidated(entity.getPolicyText(), false, first);
                return ToggleResult.refused(E1 + " " + first, problems);
            }
        }
        entity.setEnabled(!on);
        GatewayPolicyEntity saved = repository.save(entity);
        reloadEngine();
        log.info("Policy {} → {}", saved.getPolicyName(), saved.getEnabled() ? "ENABLED" : "DISABLED");
        auditService.auditPdpPolicyToggled(saved.getPolicyName(), saved.getEnabled());
        return ToggleResult.done(saved);
    }

    /** A refusal by the read check: recorded as a failed validation (D26), with every problem for the admin. */
    private PolicyCreationResult refused(String text, String error, List<PolicyReadCheck.Problem> problems) {
        auditService.auditPdpPolicyValidated(text, false, PolicyReadCheck.firstMessage(problems));
        return PolicyCreationResult.refused(error, problems);
    }

    /**
     * Reload the engine's compiled policy sets. A tenant-scoped call (admin CRUD) reloads ONLY that tenant's
     * isolated slot and refreshes the fallback set — it never clobbers other tenants' slots. A no-tenant call
     * (startup) loads the fallback set plus every known tenant's slot. This is the fix for the old
     * single-shared-list, last-writer-wins behavior.
     */
    public int reloadEngine() {
        String tenant = TenantContext.get();
        if (tenant != null && !tenant.isBlank()) {
            int count = cedarEngine.reloadTenant(tenant,
                    forEngine(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(tenant), tenant));
            cedarEngine.reloadGlobal(forEngine(repository.findByEnabledTrueOrderByPriorityAsc(), null));
            logUnreadable(repository.findAllByWsTenantName(tenant), rowChecks());
            auditService.auditPdpEngineReloaded(Math.max(count, 0));
            return count;
        }
        // Startup / no tenant context: load the fallback set + each tenant's isolated slot.
        int globalCount = cedarEngine.reloadGlobal(forEngine(repository.findByEnabledTrueOrderByPriorityAsc(), null));
        for (String t : repository.findDistinctWsTenantName()) {
            cedarEngine.reloadTenant(t, forEngine(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(t), t));
        }
        logUnreadable(repository.findAll(), rowChecks());
        auditService.auditPdpEngineReloaded(Math.max(globalCount, 0));
        return globalCount;
    }

    public Map<String, Object> getStats() {
        String tenant = TenantContext.get();
        Map<String, Object> stats = new LinkedHashMap<>();
        List<GatewayPolicyEntity> rows = tenant != null ? repository.findAllByWsTenantName(tenant) : repository.findAll();
        RowChecks checks = rowChecks();
        if (tenant != null) {
            stats.put("totalPolicies", rows.size());
            stats.put("enabledPolicies", repository.countByEnabledTrueAndWsTenantName(tenant));
            stats.put("permitPolicies", repository.countByEffectAndWsTenantName("PERMIT", tenant));
            stats.put("forbidPolicies", repository.countByEffectAndWsTenantName("FORBID", tenant));
        } else {
            stats.put("totalPolicies", repository.count());
            stats.put("enabledPolicies", repository.countByEnabledTrue());
            stats.put("permitPolicies", repository.countByEffect("PERMIT"));
            stats.put("forbidPolicies", repository.countByEffect("FORBID"));
        }
        // Stored policies with parts the gateway can't read (D25): flagged here, on their rows and at startup.
        stats.put("policiesNeedingFix", rows.stream().filter(p -> !checks.problems(p).isEmpty()).count());
        // The gateway's own intent rules aren't counted: they aren't listed with the tenant's policies, in any state.
        stats.put("engineLoaded", cedarEngine.hasPolicies(tenant));
        return stats;
    }

    /**
     * Names and ids starting with "intent-" belong to the gateway's own intent rules (intent-authZ): a rule reported
     * with such an id is trusted as one of them (for example as the call-budget rule), so an administrator's rule may
     * not take one, by its name, its {@code @id} or its policy id, ignoring case. Null when the names are fine.
     */
    static String reservedNameError(String... names) {
        for (String name : names) {
            if (name != null && com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.isIntentRule(
                    name.trim().toLowerCase(java.util.Locale.ROOT))) {
                return "Names and ids starting with '" + com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.PREFIX
                        + "' are reserved for the gateway's own rules. Choose another name.";
            }
        }
        return null;
    }

    /** A save's outcome. A refusal by the read check carries every problem; the error is the message to show. */
    public record PolicyCreationResult(boolean success, GatewayPolicyEntity policy, String error,
                                       List<PolicyReadCheck.Problem> problems) {
        public PolicyCreationResult {
            problems = problems == null ? List.of() : List.copyOf(problems);
        }

        public static PolicyCreationResult success(GatewayPolicyEntity policy) {
            return new PolicyCreationResult(true, policy, null, List.of());
        }

        public static PolicyCreationResult error(String message) {
            return new PolicyCreationResult(false, null, message, List.of());
        }

        public static PolicyCreationResult refused(String message, List<PolicyReadCheck.Problem> problems) {
            return new PolicyCreationResult(false, null, message, problems);
        }
    }

    /** A switch's outcome: done with the saved row, not found, or refused with the read check's problems. */
    public record ToggleResult(GatewayPolicyEntity policy, String error, List<PolicyReadCheck.Problem> problems) {
        public ToggleResult {
            problems = problems == null ? List.of() : List.copyOf(problems);
        }

        static ToggleResult done(GatewayPolicyEntity policy) {
            return new ToggleResult(policy, null, List.of());
        }

        static ToggleResult notFound() {
            return new ToggleResult(null, null, List.of());
        }

        static ToggleResult refused(String error, List<PolicyReadCheck.Problem> problems) {
            return new ToggleResult(null, error, problems);
        }

        public boolean found() {
            return policy != null || error != null;
        }
    }
}
