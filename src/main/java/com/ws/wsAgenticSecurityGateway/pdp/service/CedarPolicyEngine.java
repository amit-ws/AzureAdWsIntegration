package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Component
@Slf4j
public class CedarPolicyEngine implements AskReasons {

    private static class ParsedPolicy {
        String id;
        String name;
        String effect;
        /** A {@code forbid} marked {@code @outcome("approval")}: an "ask" rule, not a hard deny. */
        boolean requiresApproval;
        /** An ask rule's {@code @reason("...")}: what the person reads on its card (build order step 20). */
        String reason;

        String principalType;
        String principalEntityId;

        String actionId;
        List<String> actionIds;

        String resourceType;
        String resourceEntityId;
        List<String> resourceEntityIds;   // resource in [ X::"a", X::"b" ] — any listed resource is allowed

        List<Condition> whenConditions = new ArrayList<>();
        List<Condition> unlessConditions = new ArrayList<>();

        /** One of the gateway's own rules (engine plan M6), as the row it was compiled from says. */
        boolean system;

        String ref() {
            return id != null ? id : name;
        }
    }

    /** A condition's, or a policy's, answer for one request (engine plan M6). */
    private enum Truth { TRUE, FALSE, MISSING }

    /**
     * A policy's or a condition's answer: it holds, it doesn't, or it can't be told because a value it reads isn't on
     * the request ({@code value}, as a policy writes it), or isn't a number where a number is compared
     * ({@code notNumber}).
     */
    private record Answer(Truth truth, String value, boolean notNumber) {
        static final Answer TRUE = new Answer(Truth.TRUE, null, false);
        static final Answer FALSE = new Answer(Truth.FALSE, null, false);

        static Answer of(boolean holds) {
            return holds ? TRUE : FALSE;
        }
    }

    /** A policy that couldn't be checked for a request, and why. */
    private record Unchecked(String ref, String value, boolean notNumber) {
        String why() {
            return notNumber ? "it compares " + value + " as a number, and this request's value isn't one"
                    : "it reads " + value + ", which this request doesn't have";
        }
    }

    private static class Condition {
        enum Source {
            CONTEXT,
            PRINCIPAL,
            RESOURCE
        }

        enum Operator {
            EQ,
            NEQ,
            GT,
            LT,
            GTE,
            LTE,
            LIKE,
            CONTAINS,
            IN_GROUP,
            IN_SERVER,
            EQ_ENTITY,
            /** {@code context has N}: whether the step has the value at all (Cedar's presence test). */
            HAS
        }

        Source source;
        Operator operator;
        String field;
        String value;
        String entityType;
    }

    /** The agent details a policy reads as principal.&lt;name&gt;: the ones {@link #buildEvalContext} sets. */
    static final Set<String> AGENT_DETAILS = Set.of(
            "name", "version", "approvalStatus", "sessionId", "roles", "realmRoles", "clientRoles", "groups");

    /**
     * The agent details that are lists. On them {@code .contains("x")} asks whether the list holds exactly "x", and
     * {@code like} can't be used, because they aren't text.
     */
    static final Set<String> LIST_DETAILS = Set.of("roles", "realmRoles", "clientRoles", "groups");

    /** The resource details a policy reads as resource.&lt;name&gt;. */
    static final Set<String> RESOURCE_DETAILS = Set.of("name", "serverName", "originalName", "type");

    /**
     * The values the gateway sets itself on every step, read as context.&lt;name&gt;. A custom value never replaces one
     * of them, and a custom attribute can't take one of these names in any case.
     */
    static final Set<String> CONTEXT_NAMES = Set.of(
            "businessHours", "hour", "minute", "dayOfWeek", "month", "year",
            "sourceIp", "serverName", "resourceName", "correlationId", "argumentsFlat",
            "actChainDepth", "rootType", "rootId", "rootVerified", "actorType", "actorId", "actorVerified");

    private static final Pattern ID_ANNOTATION = Pattern.compile("@id\\(\"([^\"]+)\"\\)");

    /** Marks a forbid as an "ask" rule (REQUIRE_APPROVAL), the design's annotation (intent-authz-design §6.3). */
    private static final Pattern OUTCOME_APPROVAL_ANNOTATION =
            Pattern.compile("@outcome\\s*\\(\\s*\"approval\"\\s*\\)");

    /** An ask rule's reason for the person (build order step 20); read only on a forbid marked for approval. */
    private static final Pattern REASON_ANNOTATION = Pattern.compile("@reason\\s*\\(\\s*\"([^\"]*)\"\\s*\\)");

    private static final Pattern WHEN_BLOCK = Pattern.compile("(?s)when\\s*\\{(.+?)\\}");

    private static final Pattern UNLESS_BLOCK = Pattern.compile("(?s)unless\\s*\\{(.+?)\\}");

    private static final Pattern PRINCIPAL_IS = Pattern.compile("principal\\s+is\\s+(\\w+)");

    private static final Pattern PRINCIPAL_EQ = Pattern.compile("principal\\s*==\\s*Agent::\"([^\"]+)\"");

    private static final Pattern ACTION_EQ = Pattern.compile("action\\s*==\\s*Action::\"([^\"]+)\"");

    private static final Pattern ACTION_IN = Pattern.compile("action\\s+in\\s+\\[([^\\]]+)\\]");
    private static final Pattern ACTION_ITEM = Pattern.compile("Action::\"([^\"]+)\"");

    private static final Pattern RESOURCE_IS = Pattern.compile("resource\\s+is\\s+(\\w+)");

    private static final Pattern RESOURCE_EQ = Pattern.compile("resource\\s*==\\s*(Tool|Prompt|Resource|Skill)::\"([^\"]+)\"");

    // resource in [ Type::"a", Type::"b", ... ] — a set of allowed resources (any resource entity type).
    private static final Pattern RESOURCE_IN_SET = Pattern.compile("resource\\s+in\\s+\\[([^\\]]+)\\]");
    private static final Pattern RESOURCE_ITEM = Pattern.compile("(Tool|Prompt|Resource|Skill)::\"([^\"]+)\"");

    private static final Pattern PRINCIPAL_IN_GROUP = Pattern.compile("principal\\s+in\\s+AgentGroup::\"([^\"]+)\"");

    private static final Pattern RESOURCE_IN_SERVER = Pattern.compile("resource\\s+in\\s+Server::\"([^\"]+)\"");

    private static final Pattern COND_PRINCIPAL_EQ = Pattern.compile("principal\\s*==\\s*Agent::\"([^\"]+)\"");

    private static final Pattern COND_RESOURCE_EQ = Pattern.compile("resource\\s*==\\s*(Tool|Prompt|Resource|Skill)::\"([^\"]+)\"");

    private static final Pattern ATTR_GTE = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*>=\\s*(-?\\d+)");

    private static final Pattern ATTR_LTE = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*<=\\s*(-?\\d+)");

    private static final Pattern ATTR_GT = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*>(?!=)\\s*(-?\\d+)");

    private static final Pattern ATTR_LT = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*<(?!=)\\s*(-?\\d+)");

    private static final Pattern ATTR_LIKE = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s+like\\s+\"([^\"]+)\"");

    private static final Pattern ATTR_CONTAINS = Pattern.compile("(context|principal|resource)\\.(\\w+)\\.contains\\(\"([^\"]+)\"\\)");

    private static final Pattern ATTR_NEQ_BOOL = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*!=\\s*(true|false)");

    private static final Pattern ATTR_NEQ_STRING = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*!=\\s*\"([^\"]+)\"");

    private static final Pattern ATTR_NEQ_LONG = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*!=\\s*(-?\\d+)");

    private static final Pattern ATTR_EQ_BOOL = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*==\\s*(true|false)");

    private static final Pattern ATTR_EQ_STRING = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*==\\s*\"([^\"]+)\"");

    private static final Pattern ATTR_EQ_LONG = Pattern.compile("(context|principal|resource)\\.(\\w+)\\s*==\\s*(-?\\d+)");
    /** {@code context has N}, {@code principal has N} or {@code resource has N}: the presence test (engine plan M6). */
    private static final Pattern ATTR_HAS = Pattern.compile("^\\(?\\s*(context|principal|resource)\\s+has\\s+(\\w+)\\s*\\)?$");

    /**
     * What the engine compiles for one tenant (or the fallback set), as two views of the same rows: {@code full} has
     * every rule, the gateway's own intent rules included; {@code withoutIntent} has the same rows without the intent
     * rules, in the same order. The policy service builds both from one read of the stored rows.
     */
    public record EngineRows(List<GatewayPolicyEntity> full, List<GatewayPolicyEntity> withoutIntent) {
        public EngineRows {
            full = full == null ? List.of() : List.copyOf(full);
            withoutIntent = withoutIntent == null ? List.of() : List.copyOf(withoutIntent);
        }

        /** One list as both views: a set with no intent rules in it. */
        public static EngineRows same(List<GatewayPolicyEntity> rows) {
            return new EngineRows(rows, rows);
        }
    }

    /** Which rules decide a request: every rule, or every rule except the gateway's own intent rules. */
    public enum RuleView { FULL, WITHOUT_INTENT }

    /**
     * Watch only's two answers for one step: {@code enforced} is what the rules without intent decided for the request
     * without facts, which is what happens; {@code wouldHave} is what every rule would have decided for the request
     * with its facts (null when that check itself failed); {@code wouldNanos} is how long the second check took.
     */
    public record WatchEvaluation(PolicyEvaluationResult enforced, PolicyEvaluationResult wouldHave, long wouldNanos) {
    }

    /** One compiled set in both views. It is swapped as a whole, so a check never mixes two loads. */
    private record ParsedSet(List<ParsedPolicy> full, List<ParsedPolicy> withoutIntent) {
        static final ParsedSet EMPTY = new ParsedSet(List.of(), List.of());

        /** A null view counts as FULL: every rule applies. */
        List<ParsedPolicy> view(RuleView view) {
            return view == RuleView.WITHOUT_INTENT ? withoutIntent : full;
        }

        /**
         * How many stored policies the set holds, the gateway's own rules not counted. A stored policy that reads values
         * worked out from the person's request is only in the view with intent, so the count is taken there.
         */
        int stored() {
            return (int) full.stream().filter(p -> !p.system).count();
        }
    }

    /**
     * Per-tenant compiled policy sets — the isolated slots that make the PDP tenant-partitioned. Each value is
     * an immutable snapshot swapped atomically, so evaluation reads a consistent set with no lock.
     */
    private final Map<String, ParsedSet> policiesByTenant = new ConcurrentHashMap<>();

    /**
     * Combined fallback set, used ONLY for requests with no resolvable tenant (open mode / pre-auth). Real
     * tenants are isolated in {@link #policiesByTenant}; this preserves prior behavior for the null-tenant edge.
     */
    private volatile ParsedSet globalPolicies = ParsedSet.EMPTY;

    /** Lazily populates an unseen tenant's slot on first evaluation (and seeds its baseline guardrails). */
    private volatile TenantPolicyLoader tenantLoader;

    /** Supplies a tenant's enabled policy rows, in both views, on demand; set by {@link PolicyService} after construction. */
    public interface TenantPolicyLoader {
        EngineRows load(String tenant);
    }

    public void setTenantLoader(TenantPolicyLoader loader) {
        this.tenantLoader = loader;
    }

    public CedarPolicyEngine() {
 log.info("Cedar Policy Engine initialized (pure-Java evaluator — dynamic ABAC, tenant-partitioned)");
    }

    /** For tests: one list loaded as both views of the combined fallback set (null-tenant requests). */
    public int reloadPolicies(List<GatewayPolicyEntity> policies) {
        return reloadGlobal(EngineRows.same(policies));
    }

    /**
     * Load/replace the combined fallback policy set (used for requests with no resolvable tenant). Returns how many
     * stored policies it holds (the intent rules aren't counted).
     */
    public int reloadGlobal(EngineRows rows) {
        ParsedSet parsed = parse(rows);
        globalPolicies = parsed;
        log.info("Cedar: loaded {} policy(ies) into the combined fallback set ({} with the intent rules)",
                parsed.stored(), parsed.full().size());
        return parsed.stored();
    }

    /** Load/replace one tenant's isolated policy set (blank tenant → the fallback set). Counts as {@link #reloadGlobal}. */
    public int reloadTenant(String tenant, EngineRows rows) {
        if (tenant == null || tenant.isBlank()) {
            return reloadGlobal(rows);
        }
        ParsedSet parsed = parse(rows);
        policiesByTenant.put(tenant, parsed);
        log.info("Cedar: loaded {} policy(ies) for tenant '{}' ({} with the intent rules)",
                parsed.stored(), tenant, parsed.full().size());
        return parsed.stored();
    }

    /** Parse both views. A row in both is parsed once and shared, so an unparseable one is reported once. */
    private ParsedSet parse(EngineRows rows) {
        if (rows == null) {
            return ParsedSet.EMPTY;
        }
        Map<GatewayPolicyEntity, ParsedPolicy> seen = new IdentityHashMap<>();
        List<ParsedPolicy> withoutIntent = parse(rows.withoutIntent(), seen);
        List<ParsedPolicy> full = parse(rows.full(), seen);
        return new ParsedSet(full, withoutIntent);
    }

    /** Parse policy rows into the compiled form; returns an immutable (possibly empty) list. */
    private List<ParsedPolicy> parse(List<GatewayPolicyEntity> policies, Map<GatewayPolicyEntity, ParsedPolicy> seen) {
        if (policies == null || policies.isEmpty()) {
            return Collections.emptyList();
        }
        List<ParsedPolicy> parsed = new ArrayList<>();
        for (GatewayPolicyEntity entity : policies) {
            ParsedPolicy pp;
            if (seen.containsKey(entity)) {
                pp = seen.get(entity);
            } else {
                pp = parsePolicy(entity.getPolicyText(), entity.getPolicyName());
                if (pp != null) {
                    pp.system = entity.isSystemRule();
                }
                seen.put(entity, pp);
                if (pp == null) {
                    log.warn("Cedar: Skipped unparseable policy: {} | text='{}'",
                            entity.getPolicyName(), entity.getPolicyText());
                }
            }
            if (pp != null) {
                parsed.add(pp);
            }
        }
        return Collections.unmodifiableList(parsed);
    }

    /**
     * The compiled policy set that applies to {@code tenant}: the tenant's isolated slot (lazily loaded +
     * seeded on first use), or the combined fallback set when the tenant is unresolved.
     */
    private ParsedSet resolvePolicies(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            return globalPolicies;
        }
        ParsedSet set = policiesByTenant.get(tenant);
        if (set != null) {
            return set;
        }
        TenantPolicyLoader loader = this.tenantLoader;
        if (loader == null) {
            return globalPolicies; // loader not wired yet — fall back rather than deny
        }
        return policiesByTenant.computeIfAbsent(tenant, t -> {
            try {
                ParsedSet parsed = parse(loader.load(t));
                log.info("Cedar: lazily loaded {} policy(ies) for tenant '{}' on first use ({} with the intent rules)",
                        parsed.stored(), t, parsed.full().size());
                return parsed;
            } catch (Exception e) {
                log.error("Cedar: lazy policy load for tenant '{}' failed — treating as no policies (deny): {}",
                        t, e.getMessage());
                return ParsedSet.EMPTY;
            }
        });
    }

    public String validatePolicy(String policyText) {
        if (policyText == null || policyText.isBlank()) {
            return "Policy text is empty";
        }
        try {
            ParsedPolicy pp = parsePolicy(policyText, "validation");
            if (pp == null) {
                return "Could not parse policy: expected 'permit(...)' or 'forbid(...)' statement";
            }
            if (pp.effect == null) {
                return "Missing effect: policy must start with 'permit' or 'forbid'";
            }
            return null;
        } catch (Exception e) {
            return e.getMessage();
        }
    }

    /** True if ANY tenant slot or the fallback set has stored policies (coarse status/stats; intent rules not counted). */
    public boolean hasPolicies() {
        return globalPolicies.stored() > 0 || policiesByTenant.values().stream().anyMatch(s -> s.stored() > 0);
    }

    /** True if the given tenant has stored policies loaded (no lazy-load side effect — for stats; intent rules not counted). */
    public boolean hasPolicies(String tenant) {
        ParsedSet p = (tenant == null || tenant.isBlank()) ? globalPolicies : policiesByTenant.get(tenant);
        return p != null && p.stored() > 0;
    }

    /** For tests: every rule of the combined fallback set (null tenant), at the current time. */
    public PolicyEvaluationResult evaluate(PolicyEvaluationRequest request) {
        return evaluate(null, request, RuleView.FULL, Instant.now());
    }

    /**
     * Evaluate the request against {@code tenant}'s isolated policy set (the fallback set when tenant is null) in one
     * view, with the time rules read at {@code at}. A null view counts as FULL.
     */
    public PolicyEvaluationResult evaluate(String tenant, PolicyEvaluationRequest request, RuleView view, Instant at) {
        return evaluateParsed(resolvePolicies(tenant).view(view), tenant, request, at, false);
    }

    /**
     * Watch only: the rules without intent decide {@code offRequest}, exactly as Off does, and that is the answer that
     * counts; every rule's answer for {@code onRequest} is worked out after it, only to be recorded, and logs at DEBUG.
     * Both checks use one compiled set and one instant, so a reload in between can't make them disagree. The second
     * check never changes the first: if it throws, its answer is null.
     */
    public WatchEvaluation evaluateWatch(String tenant, PolicyEvaluationRequest offRequest,
                                         PolicyEvaluationRequest onRequest, Instant at) {
        ParsedSet set = resolvePolicies(tenant);
        PolicyEvaluationResult enforced = evaluateParsed(set.withoutIntent(), tenant, offRequest, at, false);
        long start = System.nanoTime();
        PolicyEvaluationResult wouldHave;
        try {
            wouldHave = evaluateParsed(set.full(), tenant, onRequest, at, true);
        } catch (RuntimeException e) {
            log.warn("Cedar: the would-have check failed, so it has no answer (not enforced): {}", e.toString());
            wouldHave = null;
        }
        return new WatchEvaluation(enforced, wouldHave, System.nanoTime() - start);
    }

    /**
     * Dry-run the request against an explicit set of policy rows (authoring-time "test a policy") — e.g. the
     * tenant's saved policies plus an unsaved draft. Parses on the fly; does not touch the loaded slots.
     */
    public PolicyEvaluationResult evaluateEntities(List<GatewayPolicyEntity> policies, PolicyEvaluationRequest request,
                                                   Instant at) {
        return evaluateParsed(parse(policies, new IdentityHashMap<>()), "test", request, at, false);
    }

    /**
     * A decision line: INFO for a decision that is enforced; DEBUG, marked "(not enforced)", for Watch only's would-have
     * check, so a shadow answer never reads like the real one.
     */
    private static void decisionLog(boolean shadow, String format, Object... args) {
        if (!shadow) {
            log.info(format, args);
        } else if (log.isDebugEnabled()) {
            log.debug(format + " (not enforced)", args);
        }
    }

    private PolicyEvaluationResult evaluateParsed(List<ParsedPolicy> policies, String tenant, PolicyEvaluationRequest request,
                                                  Instant at, boolean shadow) {
        long startTime = System.currentTimeMillis();

        if (policies.isEmpty()) {
            decisionLog(shadow, "Cedar: tenant={}, agent={}, action={}, resource={} → DENY (no policies configured)",
                    tenant, request.getAgentName(), request.getAction(), request.getResourceName());
            long duration = System.currentTimeMillis() - startTime;
            return PolicyEvaluationResult.noPolicies(duration);
        }

        try {
            EvalContext ctx = buildEvalContext(request, at);

            decisionLog(shadow, "Cedar EVAL: tenant='{}', principalType='{}', principalId='{}', action='{}', resourceType='{}', resourceId='{}', policiesCount={}",
                    tenant, ctx.principalType, ctx.principalId, ctx.action, ctx.resourceType, ctx.resourceId, policies.size());

            Set<String> matchedPermitPolicies = new LinkedHashSet<>();
            Set<String> matchedForbidPolicies = new LinkedHashSet<>();
            Set<String> matchedApprovalPolicies = new LinkedHashSet<>();
            // Policies a value they read was missing for (engine plan M6): a forbid or an ask that couldn't be checked
            // may still decide the answer; a permit that couldn't be checked never grants.
            List<Unchecked> uncheckedForbids = new ArrayList<>();
            List<Unchecked> uncheckedAsks = new ArrayList<>();
            List<Unchecked> uncheckedPermits = new ArrayList<>();

            for (ParsedPolicy policy : policies) {
                // One line per policy per decision: DEBUG, so the decision's own summary line stays readable at INFO.
                log.debug("Cedar MATCH CHECK: policy='{}' effect={} | principal: policy='{}' vs ctx='{}' ({}), action: policy='{}' vs ctx='{}' ({}), resource: policy='{}'/'{}' vs ctx='{}'/'{}' ({})",
                        policy.id != null ? policy.id : policy.name, policy.effect,
                        policy.principalEntityId, ctx.principalId,
                        java.util.Objects.equals(policy.principalEntityId, ctx.principalId) || policy.principalEntityId == null,
                        policy.actionId, ctx.action,
                        java.util.Objects.equals(policy.actionId, ctx.action) || policy.actionId == null,
                        policy.resourceType, policy.resourceEntityId, ctx.resourceType, ctx.resourceId,
                        (java.util.Objects.equals(policy.resourceType, ctx.resourceType) || policy.resourceType == null)
                                && (java.util.Objects.equals(policy.resourceEntityId, ctx.resourceId) || policy.resourceEntityId == null));
                Answer answer = matches(policy, ctx);
                String policyRef = policy.ref();
                if (answer.truth() == Truth.MISSING) {
                    Unchecked u = new Unchecked(policyRef, answer.value(), answer.notNumber());
                    if (!"forbid".equals(policy.effect)) {
                        uncheckedPermits.add(u);
                    } else if (policy.requiresApproval) {
                        uncheckedAsks.add(u);
                    } else {
                        uncheckedForbids.add(u);
                    }
                } else if (answer.truth() == Truth.TRUE) {
                    if ("forbid".equals(policy.effect) && policy.requiresApproval) {
                        // An "ask" rule: remember it and keep scanning, so a later hard forbid still wins.
                        matchedApprovalPolicies.add(policyRef);
                    } else if ("forbid".equals(policy.effect)) {
                        // A forbid that holds decides, whatever any policy that couldn't be checked would have said.
                        matchedForbidPolicies.add(policyRef);
                        long duration = System.currentTimeMillis() - startTime;
                        decisionLog(shadow, "Cedar: agent={}, action={}, resource={} → DENY ({}ms, forbid={}, short-circuit)",
                                request.getAgentName(), request.getAction(),
                                request.getResourceName(), duration, matchedForbidPolicies);
                        return PolicyEvaluationResult.deny(matchedForbidPolicies, duration);
                    } else {
                        matchedPermitPolicies.add(policyRef);
                    }
                }
            }

            long duration = System.currentTimeMillis() - startTime;

            // Fail closed (engine plan M6): the answer with every policy that couldn't be checked left out, and the
            // answer with each such forbid and ask applying. When they differ, the missing value decides, so the request
            // is denied with an error naming the policy and the value; when they agree, that answer stands.
            String leftOut = !matchedPermitPolicies.isEmpty()
                    ? (matchedApprovalPolicies.isEmpty() ? "ALLOW" : "REQUIRE_APPROVAL") : "DENY";
            String applying = !uncheckedForbids.isEmpty() ? "DENY" : !matchedPermitPolicies.isEmpty()
                    ? (matchedApprovalPolicies.isEmpty() && uncheckedAsks.isEmpty() ? "ALLOW" : "REQUIRE_APPROVAL")
                    : "DENY";
            List<Unchecked> unchecked = new ArrayList<>(uncheckedForbids);
            unchecked.addAll(uncheckedAsks);
            unchecked.addAll(uncheckedPermits);
            String uncheckedNote = uncheckedNote(unchecked);
            if (!leftOut.equals(applying)) {
                Unchecked first = !uncheckedForbids.isEmpty() ? uncheckedForbids.get(0) : uncheckedAsks.get(0);
                String reason = "Policy '" + first.ref() + "' couldn't be checked: " + first.why()
                        + ", so the request is denied (fail-closed).";
                if (shadow) {
                    log.debug("Cedar: agent={}, action={}, resource={} → DENY ({}ms, {}) (not enforced)",
                            request.getAgentName(), request.getAction(), request.getResourceName(), duration, reason);
                } else {
                    log.warn("Cedar: agent={}, action={}, resource={} → DENY ({}ms, {})",
                            request.getAgentName(), request.getAction(), request.getResourceName(), duration, reason);
                }
                return PolicyEvaluationResult.builder()
                        .decision("DENY")
                        .matchedPolicies(Set.of())
                        .reason(reason)
                        .decisionBasis("EVAL_ERROR")
                        .evaluationDurationMs(duration)
                        .hasErrors(true)
                        .diagnostics(uncheckedNote)
                        .build();
            }
            if (uncheckedNote != null) {
                log.debug("Cedar: {} (the answer is the same either way)", uncheckedNote);
            }

            if (!matchedPermitPolicies.isEmpty() && !matchedApprovalPolicies.isEmpty()) {
                // Allowed by a permit, but an ask rule matched: the person must approve. With no permit the
                // request falls through to DENY below, because an ask rule can never create a permission.
                decisionLog(shadow, "Cedar: agent={}, action={}, resource={} → REQUIRE_APPROVAL ({}ms, permit={}, ask={})",
                        request.getAgentName(), request.getAction(),
                        request.getResourceName(), duration, matchedPermitPolicies, matchedApprovalPolicies);
                return withNote(PolicyEvaluationResult.requireApproval(matchedApprovalPolicies, duration), uncheckedNote);
            }

            if (!matchedPermitPolicies.isEmpty()) {
                decisionLog(shadow, "Cedar: agent={}, action={}, resource={} → ALLOW ({}ms, permit={})",
                        request.getAgentName(), request.getAction(),
                        request.getResourceName(), duration, matchedPermitPolicies);
                return withNote(PolicyEvaluationResult.allow(matchedPermitPolicies, duration), uncheckedNote);
            }

            String diagnostic = null;
            for (ParsedPolicy policy : policies) {
                String policyRef = policy.ref();
                // The gateway's own gate is a forbid-with-unless that matches every step; it is never the missing
                // permit's cause, so it isn't named here.
                if ("forbid".equals(policy.effect)
                        && !policy.unlessConditions.isEmpty()
                        && !policy.system
                        && matchesIgnoringUnless(policy, ctx)) {
                    diagnostic = String.format(
                            "Policy '%s' is a forbid-with-unless that exempted this request, "
                                    + "but no permit policy exists to actually allow it. The unless clause "
                                    + "only removes a forbid — it does not grant access. Consider adding a "
                                    + "permit for the allowed resource instead.",
                            policyRef);
                    if (shadow) {
                        log.debug("Cedar DIAGNOSTIC: {} (not enforced)", diagnostic);
                    } else {
                        log.warn("Cedar DIAGNOSTIC: {}", diagnostic);
                    }
                    break;
                }
            }

            decisionLog(shadow, "Cedar: agent={}, action={}, resource={} → DENY ({}ms, no matching policy)",
                    request.getAgentName(), request.getAction(),
                    request.getResourceName(), duration);

            String notes = diagnostic == null ? uncheckedNote
                    : uncheckedNote == null ? diagnostic : diagnostic + " " + uncheckedNote;
            if (notes != null) {
                return PolicyEvaluationResult.builder()
                        .decision("DENY")
                        .matchedPolicies(Set.of())
                        .reason("No matching permit policy (default deny)")
                        .decisionBasis("DEFAULT_DENY")
                        .evaluationDurationMs(duration)
                        .diagnostics(notes)
                        .build();
            }
            return PolicyEvaluationResult.deny(Set.of(), duration);

        } catch (Exception e) {
            long duration = System.currentTimeMillis() - startTime;
            if (shadow) {
                log.warn("Cedar evaluation error in the would-have check (not enforced): {}", e.getMessage(), e);
            } else {
                log.error("Cedar evaluation error — failing CLOSED (request DENIED): {}", e.getMessage(), e);
            }

            // Fail-closed: if the decision engine itself errors, deny the request. A crash in the
            // gate must never become a security bypass (a forbid policy could have been about to
            // match). The error is surfaced loudly via reason/diagnostics/hasErrors + the audit
            // deny, so the bug is found and fixed rather than silently allowing traffic through.
            return PolicyEvaluationResult.builder()
                    .decision("DENY")
                    .matchedPolicies(Set.of())
                    .reason("Policy evaluation error (fail-closed, denied): " + e.getMessage())
                    .decisionBasis("EVAL_ERROR")
                    .evaluationDurationMs(duration)
                    .hasErrors(true)
                    .diagnostics(e.getMessage())
                    .build();
        }
    }

    /** The policies that couldn't be checked for a request, in one line for the diagnostics; null when none. */
    private static String uncheckedNote(List<Unchecked> unchecked) {
        if (unchecked.isEmpty()) {
            return null;
        }
        StringBuilder b = new StringBuilder("Couldn't be checked: ");
        for (int i = 0; i < unchecked.size(); i++) {
            Unchecked u = unchecked.get(i);
            b.append(i == 0 ? "" : "; ").append("policy '").append(u.ref()).append("' (").append(u.why()).append(")");
        }
        return b.append(".").toString();
    }

    private static PolicyEvaluationResult withNote(PolicyEvaluationResult r, String note) {
        return note == null ? r : r.toBuilder().diagnostics(note).build();
    }

    /** How one policy answered a dry-run request (engine plan M6). */
    public enum PolicyState { APPLIES, DOES_NOT_APPLY, COULD_NOT_CHECK }

    /**
     * One policy's answer in a dry run: the row it came from (its place in the list given), its id, whether it permits
     * or forbids, whether it asks the person, whether it is one of the gateway's own rules, its answer, and when it
     * couldn't be checked, the value it reads as a policy writes it and whether that value was there but wasn't a
     * number.
     */
    public record PolicyAnswer(int row, String id, boolean permit, boolean asks, boolean system, PolicyState state,
                               String value, boolean notNumber) {
    }

    /** A dry run's decision, made exactly as a live one, and every policy's own answer, in the order given. */
    public record Explained(PolicyEvaluationResult result, List<PolicyAnswer> answers) {
    }

    /**
     * Dry-run the request against explicit policy rows, like {@link #evaluateEntities}, and also say how each policy
     * answered it, every one of them (not only the one that decided). Parses on the fly; touches no loaded slot. A row
     * that can't be parsed has no answer, as it has no part in the decision.
     */
    public Explained explain(List<GatewayPolicyEntity> policies, PolicyEvaluationRequest request, Instant at) {
        List<ParsedPolicy> parsed = new ArrayList<>();
        List<Integer> rows = new ArrayList<>();
        List<GatewayPolicyEntity> given = policies == null ? List.of() : policies;
        for (int i = 0; i < given.size(); i++) {
            GatewayPolicyEntity e = given.get(i);
            ParsedPolicy pp = parsePolicy(e.getPolicyText(), e.getPolicyName());
            if (pp == null) {
                log.warn("Cedar: Skipped unparseable policy in a dry run: {}", e.getPolicyName());
                continue;
            }
            pp.system = e.isSystemRule();
            parsed.add(pp);
            rows.add(i);
        }
        PolicyEvaluationResult result = evaluateParsed(parsed, "test", request, at, false);
        List<PolicyAnswer> answers = new ArrayList<>(parsed.size());
        try {
            EvalContext ctx = buildEvalContext(request, at);
            for (int k = 0; k < parsed.size(); k++) {
                ParsedPolicy p = parsed.get(k);
                Answer a = matches(p, ctx);
                PolicyState state = switch (a.truth()) {
                    case TRUE -> PolicyState.APPLIES;
                    case FALSE -> PolicyState.DOES_NOT_APPLY;
                    case MISSING -> PolicyState.COULD_NOT_CHECK;
                };
                answers.add(new PolicyAnswer(rows.get(k), p.ref(), !"forbid".equals(p.effect), p.requiresApproval,
                        p.system, state, a.value(), a.notNumber()));
            }
        } catch (RuntimeException e) {
            log.warn("Cedar: the dry run's per-policy answers couldn't be worked out: {}", e.toString());
            answers.clear();
        }
        return new Explained(result, List.copyOf(answers));
    }

    /**
     * The id a policy is reported by when it decides: its {@code @id} as the evaluator reads it (line comments
     * stripped first), else its name. Used to check that an administrator's rule can't be reported under a reserved
     * id, for example with a decoy {@code @id} hidden in a comment.
     */
    public static String reportedId(String policyText, String name) {
        if (policyText == null || policyText.isBlank()) {
            return name;
        }
        Matcher m = ID_ANNOTATION.matcher(policyText.replaceAll("//[^\n]*", "").trim());
        return m.find() ? m.group(1) : name;
    }

    /** One condition as the engine reads it (source, operator and kind as the engine names them). */
    record ReadCondition(String source, String operator, String field, String value, String kind) {}

    /** A policy as the engine reads it, for the save check to compare with its own reading. */
    record Reading(String effect, boolean approval, String id, String principalType, String principalId,
                   String actionId, List<String> actionIds, String resourceType, String resourceId,
                   List<String> resourceIds, List<ReadCondition> when, List<ReadCondition> unless) {}

    /** How the engine reads this text, or null when it can't read it as a policy at all. */
    static Reading readForCheck(String policyText) {
        ParsedPolicy pp = parsePolicy(policyText, "check");
        if (pp == null) {
            return null;
        }
        return new Reading(pp.effect, pp.requiresApproval, pp.id, pp.principalType, pp.principalEntityId,
                pp.actionId, pp.actionIds == null ? null : List.copyOf(pp.actionIds), pp.resourceType,
                pp.resourceEntityId, pp.resourceEntityIds == null ? null : List.copyOf(pp.resourceEntityIds),
                readConditions(pp.whenConditions), readConditions(pp.unlessConditions));
    }

    private static List<ReadCondition> readConditions(List<Condition> conditions) {
        List<ReadCondition> out = new ArrayList<>(conditions.size());
        for (Condition c : conditions) {
            out.add(new ReadCondition(c.source == null ? null : c.source.name(),
                    c.operator == null ? null : c.operator.name(), c.field, c.value, c.entityType));
        }
        return out;
    }

    /** Whether {@code text} is an ask policy: a forbid marked {@code @outcome("approval")}, read the engine's way. */
    public static boolean asksThePerson(String text) {
        ParsedPolicy p = parsePolicy(text, null);
        return p != null && p.requiresApproval;
    }

    /** An ask policy's reason for the person, read the engine's way; null for any other policy or none written. */
    public static String personReason(String text) {
        ParsedPolicy p = parsePolicy(text, null);
        return p != null ? p.reason : null;
    }

    private static String reasonIn(String clean) {
        Matcher m = REASON_ANNOTATION.matcher(clean);
        if (!m.find()) {
            return null;
        }
        String r = m.group(1).strip();
        return r.isEmpty() ? null : r;
    }

    @Override
    public Optional<String> reasonFor(String tenant, String policyRef) {
        if (policyRef == null) {
            return Optional.empty();
        }
        for (ParsedPolicy p : resolvePolicies(tenant).full()) {
            String ref = p.id != null ? p.id : p.name;
            if (policyRef.equals(ref) && p.requiresApproval && p.reason != null
                    && PolicyReadCheck.reasonProblem(p.reason, p.id, p.name) == null) {
                return Optional.of(p.reason);
            }
        }
        return Optional.empty();
    }

    private static ParsedPolicy parsePolicy(String policyText, String name) {
        if (policyText == null || policyText.isBlank()) return null;

        String clean = policyText.replaceAll("//[^\n]*", "").trim();

        ParsedPolicy pp = new ParsedPolicy();
        pp.name = name;

        Matcher idMatch = ID_ANNOTATION.matcher(clean);
        if (idMatch.find()) {
            pp.id = idMatch.group(1);
        }

        String lowerClean = clean.toLowerCase();
        int permitIdx = lowerClean.indexOf("permit");
        int forbidIdx = lowerClean.indexOf("forbid");

        if (permitIdx < 0 && forbidIdx < 0) return null;

        if (forbidIdx >= 0 && (permitIdx < 0 || forbidIdx < permitIdx)) {
            pp.effect = "forbid";
        } else {
            pp.effect = "permit";
        }

        // @outcome("approval") only has meaning on a forbid; on a permit it is ignored.
        pp.requiresApproval = "forbid".equals(pp.effect) && OUTCOME_APPROVAL_ANNOTATION.matcher(clean).find();
        pp.reason = pp.requiresApproval ? reasonIn(clean) : null;

        int effectStart = "forbid".equals(pp.effect) ? forbidIdx : permitIdx;
        int parenStart = clean.indexOf('(', effectStart);
        if (parenStart < 0) return null;

        int parenEnd = findMatchingParen(clean, parenStart);
        if (parenEnd < 0) return null;

        String headClause = clean.substring(parenStart + 1, parenEnd);

        Matcher principalEqMatch = PRINCIPAL_EQ.matcher(headClause);
        if (principalEqMatch.find()) {
            pp.principalType = "Agent";
            pp.principalEntityId = principalEqMatch.group(1);
        } else {
            Matcher principalIsMatch = PRINCIPAL_IS.matcher(headClause);
            if (principalIsMatch.find()) {
                pp.principalType = principalIsMatch.group(1);
            }
        }

        Matcher actionEqMatch = ACTION_EQ.matcher(headClause);
        if (actionEqMatch.find()) {
            pp.actionId = actionEqMatch.group(1);
        }

        Matcher actionInMatch = ACTION_IN.matcher(headClause);
        if (actionInMatch.find()) {
            pp.actionIds = new ArrayList<>();
            Matcher itemMatch = ACTION_ITEM.matcher(actionInMatch.group(1));
            while (itemMatch.find()) {
                pp.actionIds.add(itemMatch.group(1));
            }
        }

        Matcher resourceEqMatch = RESOURCE_EQ.matcher(headClause);
        Matcher resourceInSetMatch = RESOURCE_IN_SET.matcher(headClause);
        if (resourceEqMatch.find()) {
            pp.resourceType = resourceEqMatch.group(1);
            pp.resourceEntityId = resourceEqMatch.group(2);
        } else if (resourceInSetMatch.find()) {
            // resource in [ Type::"a", Type::"b", ... ] — allowed iff the request resource is one of the listed.
            pp.resourceEntityIds = new ArrayList<>();
            Matcher itemMatch = RESOURCE_ITEM.matcher(resourceInSetMatch.group(1));
            while (itemMatch.find()) {
                if (pp.resourceType == null) {
                    pp.resourceType = itemMatch.group(1);   // homogeneous sets: type from the first entry
                }
                pp.resourceEntityIds.add(itemMatch.group(2));
            }
        } else {
            Matcher resourceIsMatch = RESOURCE_IS.matcher(headClause);
            if (resourceIsMatch.find()) {
                pp.resourceType = resourceIsMatch.group(1);
            }
        }

        String afterHead = clean.substring(parenEnd + 1);

        Matcher whenMatch = WHEN_BLOCK.matcher(afterHead);
        if (whenMatch.find()) {
            pp.whenConditions = parseConditions(whenMatch.group(1));
        }

        Matcher unlessMatch = UNLESS_BLOCK.matcher(afterHead);
        if (unlessMatch.find()) {
            pp.unlessConditions = parseConditions(unlessMatch.group(1));
        }

        return pp;
    }

    private static List<Condition> parseConditions(String body) {
        List<Condition> conditions = new ArrayList<>();
        String[] fragments = body.split("&&");

        for (String fragment : fragments) {
            String frag = fragment.trim();
            if (frag.isEmpty()) continue;

            Condition c = parseSingleCondition(frag);
            if (c != null) {
                conditions.add(c);
            } else {
 log.debug("Cedar: Unrecognized condition fragment: {}", frag);
            }
        }

        return conditions;
    }

    private static Condition parseSingleCondition(String fragment) {
        Matcher m;

        m = PRINCIPAL_IN_GROUP.matcher(fragment);
        if (m.find()) {
            Condition c = new Condition();
            c.source = Condition.Source.PRINCIPAL;
            c.operator = Condition.Operator.IN_GROUP;
            c.field = m.group(1);
            return c;
        }

        m = RESOURCE_IN_SERVER.matcher(fragment);
        if (m.find()) {
            Condition c = new Condition();
            c.source = Condition.Source.RESOURCE;
            c.operator = Condition.Operator.IN_SERVER;
            c.field = m.group(1);
            return c;
        }

        m = COND_PRINCIPAL_EQ.matcher(fragment);
        if (m.find()) {
            Condition c = new Condition();
            c.source = Condition.Source.PRINCIPAL;
            c.operator = Condition.Operator.EQ_ENTITY;
            c.field = m.group(1);
            return c;
        }

        m = COND_RESOURCE_EQ.matcher(fragment);
        if (m.find()) {
            Condition c = new Condition();
            c.source = Condition.Source.RESOURCE;
            c.operator = Condition.Operator.EQ_ENTITY;
            c.entityType = m.group(1);
            c.field = m.group(2);
            return c;
        }

        m = ATTR_LIKE.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.LIKE);
        }

        m = ATTR_CONTAINS.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.CONTAINS);
        }

        m = ATTR_GTE.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.GTE);
        }

        m = ATTR_LTE.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.LTE);
        }

        m = ATTR_GT.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.GT);
        }

        m = ATTR_LT.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.LT);
        }

        m = ATTR_NEQ_BOOL.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.NEQ);
        }

        m = ATTR_NEQ_STRING.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.NEQ);
        }

        m = ATTR_NEQ_LONG.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.NEQ);
        }

        m = ATTR_EQ_BOOL.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.EQ);
        }

        m = ATTR_EQ_STRING.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.EQ);
        }

        m = ATTR_EQ_LONG.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), m.group(3), Condition.Operator.EQ);
        }

        // Last, and only as the whole condition, so a quoted value that happens to read "context has x" stays a value.
        m = ATTR_HAS.matcher(fragment);
        if (m.find()) {
            return buildAttrCondition(m.group(1), m.group(2), null, Condition.Operator.HAS);
        }

        return null;
    }

    private static Condition buildAttrCondition(String sourceStr, String field, String value, Condition.Operator operator) {
        Condition c = new Condition();
        c.source = parseSource(sourceStr);
        c.operator = operator;
        c.field = field;
        c.value = value;
        return c;
    }

    private static Condition.Source parseSource(String source) {
        return switch (source.toLowerCase()) {
            case "principal" -> Condition.Source.PRINCIPAL;
            case "resource" -> Condition.Source.RESOURCE;
            default -> Condition.Source.CONTEXT;
        };
    }

    private static int findMatchingParen(String s, int pos) {
        int depth = 0;
        boolean inQuote = false;
        for (int i = pos; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' && (i == 0 || s.charAt(i - 1) != '\\')) {
                inQuote = !inQuote;
                continue;
            }
            if (inQuote) continue;
            if (c == '(') depth++;
            if (c == ')') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    static class EvalContext {
        String principalType;
        String principalId;
        String action;
        String resourceType;
        String resourceId;

        Map<String, Object> principalAttrs = new HashMap<>();
        Map<String, Object> resourceAttrs = new HashMap<>();
        Map<String, Object> contextAttrs = new HashMap<>();
        java.util.Set<String> principalGroups = new java.util.HashSet<>();
        /** The four list details as sets, so .contains asks whether the list holds that exact item. */
        Map<String, Set<String>> principalLists = new HashMap<>();
    }

    EvalContext buildEvalContext(PolicyEvaluationRequest request, Instant at) {
        EvalContext ctx = new EvalContext();

        ctx.principalType = "Agent";
        ctx.principalId = request.getAgentName();
        ctx.action = request.getAction();
        ctx.resourceType = request.getResourceType() != null ? request.getResourceType() : "Tool";
        ctx.resourceId = request.getResourceName();

        putIfNotNull(ctx.principalAttrs, "name", request.getAgentName());
        putIfNotNull(ctx.principalAttrs, "version", request.getAgentVersion());
        putIfNotNull(ctx.principalAttrs, "approvalStatus", request.getAgentApprovalStatus());
        putIfNotNull(ctx.principalAttrs, "sessionId", request.getAgentSessionId());

        // User (root) roles from the JWT — exposed so policies can do attribute-based access control on the
        // human/NHI identity, e.g. permit(...) when { principal.roles.contains("finance") }. Space-joined so
        // the substring-based contains/like operators work. (Groups, if the IdP emits them, arrive via
        // customClaims, which are merged into the context below.)
        ctx.principalAttrs.put("roles", joinValues(request.getAgentRoles()));
        ctx.principalAttrs.put("realmRoles", joinValues(request.getRealmRoles()));
        ctx.principalAttrs.put("clientRoles", joinValues(request.getClientRoles()));
        // Group memberships (Keycloak groups, normalized) — the set backs `principal in AgentGroup::"..."`,
        // and the space-joined attr backs `principal.groups.contains("...")` for attribute-style policies.
        ctx.principalAttrs.put("groups", joinValues(request.getAgentGroups()));
        if (request.getAgentGroups() != null) {
            ctx.principalGroups.addAll(request.getAgentGroups());
        }
        ctx.principalLists.put("roles", itemsOf(request.getAgentRoles()));
        ctx.principalLists.put("realmRoles", itemsOf(request.getRealmRoles()));
        ctx.principalLists.put("clientRoles", itemsOf(request.getClientRoles()));
        ctx.principalLists.put("groups", itemsOf(request.getAgentGroups()));

        putIfNotNull(ctx.resourceAttrs, "name", request.getResourceName());
        putIfNotNull(ctx.resourceAttrs, "serverName", request.getServerName());
        putIfNotNull(ctx.resourceAttrs, "originalName", request.getOriginalName());
        putIfNotNull(ctx.resourceAttrs, "type", request.getResourceType());

        // The step's one instant, read in the JVM's zone as LocalDateTime.now() did: both of Watch only's checks see the
        // same time, and the time rules keep today's zone.
        LocalDateTime now = LocalDateTime.ofInstant(at, ZoneId.systemDefault());
        ctx.contextAttrs.put("businessHours", isBusinessHours(now));
        ctx.contextAttrs.put("hour", (long) now.getHour());
        ctx.contextAttrs.put("minute", (long) now.getMinute());
        ctx.contextAttrs.put("dayOfWeek", now.getDayOfWeek().name());
        ctx.contextAttrs.put("month", now.getMonth().name());
        ctx.contextAttrs.put("year", (long) now.getYear());

        putIfNotNull(ctx.contextAttrs, "sourceIp", request.getSourceIp());
        putIfNotNull(ctx.contextAttrs, "serverName", request.getServerName());
        putIfNotNull(ctx.contextAttrs, "resourceName", request.getResourceName());
        putIfNotNull(ctx.contextAttrs, "correlationId", request.getCorrelationId());
        ctx.contextAttrs.put("argumentsFlat", flattenArguments(request.getArguments()));

        // Delegation lineage (act_chain) — exposed as flat context attributes so policies can gate on it,
        // e.g. context.rootVerified == true, context.rootType == "human", context.actChainDepth <= 2.
        java.util.List<java.util.Map<String, Object>> actChain = request.getActChain();
        if (actChain != null && !actChain.isEmpty()) {
            ctx.contextAttrs.put("actChainDepth", (long) actChain.size());
            java.util.Map<String, Object> root = actChain.get(0);
            java.util.Map<String, Object> actor = actChain.get(actChain.size() - 1);
            if (root.get("type") != null) ctx.contextAttrs.put("rootType", String.valueOf(root.get("type")));
            if (root.get("id") != null) ctx.contextAttrs.put("rootId", String.valueOf(root.get("id")));
            ctx.contextAttrs.put("rootVerified", Boolean.TRUE.equals(root.get("verified")));
            if (actor.get("type") != null) ctx.contextAttrs.put("actorType", String.valueOf(actor.get("type")));
            if (actor.get("id") != null) ctx.contextAttrs.put("actorId", String.valueOf(actor.get("id")));
            ctx.contextAttrs.put("actorVerified", Boolean.TRUE.equals(actor.get("verified")));
        }

        if (request.getCustomAttributes() != null) {
            // A custom value never stands in for one the gateway sets itself, even one it left unset on this step.
            request.getCustomAttributes().forEach((name, value) -> {
                if (!CONTEXT_NAMES.contains(name)) {
                    ctx.contextAttrs.put(name, value);
                }
            });
        }

        return ctx;
    }

    private String flattenArguments(Map<String, Object> arguments) {
        if (arguments == null || arguments.isEmpty()) {
            return "";
        }
        return arguments.entrySet().stream()
                .map(e -> e.getKey() + "=" + (e.getValue() != null ? e.getValue().toString() : "null"))
                .collect(Collectors.joining(" "));
    }

    private void putIfNotNull(Map<String, Object> map, String key, Object value) {
        if (value != null) {
            map.put(key, value);
        }
    }

    /** A list detail's items as a set (no null items). */
    private static Set<String> itemsOf(java.util.List<String> values) {
        if (values == null || values.isEmpty()) {
            return Set.of();
        }
        Set<String> items = new HashSet<>();
        for (String v : values) {
            if (v != null) {
                items.add(v);
            }
        }
        return items;
    }

    /** Space-joins a list into one string for the == and like comparisons; "" when empty. */
    private static String joinValues(java.util.List<String> values) {
        return (values == null || values.isEmpty()) ? "" : String.join(" ", values);
    }

    /** The first part of a policy: its principal, action and resource. Never depends on a value that could be missing. */
    private static boolean headMatches(ParsedPolicy policy, EvalContext ctx) {
        if (policy.principalType != null && !policy.principalType.equalsIgnoreCase(ctx.principalType)) {
            return false;
        }
        if (policy.principalEntityId != null && !policy.principalEntityId.equals(ctx.principalId)) {
            return false;
        }

        if (policy.actionId != null && !policy.actionId.equalsIgnoreCase(ctx.action)) {
            return false;
        }
        if (policy.actionIds != null && !policy.actionIds.isEmpty()
                && policy.actionIds.stream().noneMatch(a -> a.equalsIgnoreCase(ctx.action))) {
            return false;
        }

        if (policy.resourceType != null && !policy.resourceType.equalsIgnoreCase(ctx.resourceType)) {
            return false;
        }
        if (policy.resourceEntityId != null && !policy.resourceEntityId.equals(ctx.resourceId)) {
            return false;
        }
        return policy.resourceEntityIds == null || policy.resourceEntityIds.isEmpty()
                || policy.resourceEntityIds.stream().anyMatch(r -> r.equals(ctx.resourceId));
    }

    /**
     * Whether the policy applies to the request (engine plan M6): the head must match, every {@code when} condition
     * hold and no {@code unless} condition hold. A condition on a value the request doesn't have is neither true nor
     * false, so the conditions join the three-valued way: one that is false decides on its own (a false {@code when},
     * a true {@code unless}); otherwise one that couldn't be told leaves the whole policy untold, naming the first such
     * value.
     */
    private Answer matches(ParsedPolicy policy, EvalContext ctx) {
        if (!headMatches(policy, ctx)) {
            return Answer.FALSE;
        }
        Answer untold = null;
        for (Condition cond : policy.whenConditions) {
            Answer a = evaluateCondition(cond, ctx);
            if (a.truth() == Truth.FALSE) {
                return Answer.FALSE;
            }
            if (a.truth() == Truth.MISSING && untold == null) {
                untold = a;
            }
        }
        for (Condition cond : policy.unlessConditions) {
            Answer a = evaluateCondition(cond, ctx);
            if (a.truth() == Truth.TRUE) {
                return Answer.FALSE;
            }
            if (a.truth() == Truth.MISSING && untold == null) {
                untold = a;
            }
        }
        return untold != null ? untold : Answer.TRUE;
    }

    /** For the default-deny note only: the head matches and every {@code when} condition holds for certain. */
    private boolean matchesIgnoringUnless(ParsedPolicy policy, EvalContext ctx) {
        if (!headMatches(policy, ctx)) {
            return false;
        }
        for (Condition cond : policy.whenConditions) {
            if (evaluateCondition(cond, ctx).truth() != Truth.TRUE) {
                return false;
            }
        }
        return true;
    }

    public String getSemanticWarnings(String policyText) {
        if (policyText == null || policyText.isBlank()) return null;

        ParsedPolicy pp = parsePolicy(policyText, "semantic-check");
        if (pp == null) return null;

        if ("forbid".equals(pp.effect) && !pp.unlessConditions.isEmpty()) {
            return "This is a forbid-with-unless policy. The 'unless' clause only exempts "
                    + "requests from being forbidden — it does NOT grant access. In the gateway's "
                    + "default-deny system, exempted requests with no matching permit policy will "
                    + "still be DENIED. If your intent is to allow only specific resources, use a "
                    + "'permit' policy instead.";
        }

        return null;
    }

    public Map<String, String> extractPolicyReferences(String policyText) {
        Map<String, String> refs = new LinkedHashMap<>();
        if (policyText == null || policyText.isBlank()) return refs;

        String clean = policyText.replaceAll("//[^\n]*", "").trim();

        Matcher m = PRINCIPAL_EQ.matcher(clean);
        if (m.find()) {
            refs.put("agentName", m.group(1));
        }

        m = RESOURCE_EQ.matcher(clean);
        if (m.find()) {
            refs.put("capabilityType", m.group(1));
            refs.put("capabilityName", m.group(2));
        }

        m = ACTION_EQ.matcher(clean);
        if (m.find()) {
            refs.put("actionName", m.group(1));
        }

        m = RESOURCE_IN_SERVER.matcher(clean);
        if (m.find()) {
            refs.put("serverName", m.group(1));
        }

        if (!refs.containsKey("serverName") && refs.containsKey("capabilityName")) {
            String cap = refs.get("capabilityName");
            int sep = cap.indexOf('_');
            if (sep > 0) {
                refs.put("serverName", cap.substring(0, sep));
            }
        }

        return refs;
    }

    /** A policy's principal scope, recovered from its Cedar head for the queryable read-model (never for eval). */
    public record PolicyPrincipal(String kind, String id) {}

    /**
     * Recover the principal a policy scopes to, for the admin "policies for agent X" read-model. Mirrors the
     * runtime principal parsing ({@link #PRINCIPAL_EQ} / {@link #PRINCIPAL_IN_GROUP} / {@link #PRINCIPAL_IS}):
     * {@code principal == Agent::"x"} ⇒ (AGENT, x); {@code principal in AgentGroup::"g"} ⇒ (AGENT_GROUP, g);
     * {@code principal is <Type>} ⇒ (AGENT_TYPE, Type); anything else — a bare/unconstrained principal such as
     * a lineage guardrail — ⇒ (ANY, null), the same null-means-wildcard semantics {@link #matches} applies.
     * Purely descriptive: the evaluator still decides applicability from {@code policyText}; this is never read
     * during a decision, so it can never change one.
     */
    public PolicyPrincipal extractPrincipal(String policyText) {
        if (policyText == null || policyText.isBlank()) return new PolicyPrincipal("ANY", null);
        String clean = policyText.replaceAll("//[^\n]*", "").trim();
        Matcher m = PRINCIPAL_EQ.matcher(clean);
        if (m.find()) return new PolicyPrincipal("AGENT", m.group(1));
        m = PRINCIPAL_IN_GROUP.matcher(clean);
        if (m.find()) return new PolicyPrincipal("AGENT_GROUP", m.group(1));
        m = PRINCIPAL_IS.matcher(clean);
        if (m.find()) return new PolicyPrincipal("AGENT_TYPE", m.group(1));
        return new PolicyPrincipal("ANY", null);
    }

    /** A single target a policy scopes to. {@code resource in [ … ]} yields one {@code PolicyResource} per item. */
    public record PolicyResource(String kind, String id) {}

    /**
     * Recover <em>every</em> resource a policy targets — the resource-side mirror of {@link #extractPrincipal},
     * for the CISO Blast-Radius read-model. Unlike a principal (always one), a policy can name many targets, so
     * this returns a list, one entry per target:
     * <ul>
     *   <li>{@code resource == Tool::"x"} ⇒ [(TOOL, x)] — a single named target;</li>
     *   <li>{@code resource in [Skill::"a", Tool::"b"]} ⇒ [(SKILL, a), (TOOL, b)] — many, types may be mixed;</li>
     *   <li>{@code resource is <Type>} ⇒ [(&lt;TYPE&gt;, null)] — any resource of that type;</li>
     *   <li>a bare, unconstrained {@code resource} ⇒ [(ANY, null)].</li>
     * </ul>
     * Kinds: TOOL | SKILL | PROMPT | RESOURCE | &lt;TYPE&gt; | ANY. Computed on demand (no persistence) and purely
     * descriptive — never read during a decision, so it can never change one. Always returns at least one entry.
     */
    public List<PolicyResource> extractResources(String policyText) {
        if (policyText == null || policyText.isBlank()) return List.of(new PolicyResource("ANY", null));
        String clean = policyText.replaceAll("//[^\n]*", "").trim();

        // resource == Tool::"x" — a single named target.
        Matcher eq = RESOURCE_EQ.matcher(clean);
        if (eq.find()) {
            return List.of(new PolicyResource(eq.group(1).toUpperCase(), eq.group(2)));
        }
        // resource in [Tool::"a", Skill::"b", …] — many targets, types may be mixed.
        Matcher inSet = RESOURCE_IN_SET.matcher(clean);
        if (inSet.find()) {
            List<PolicyResource> targets = new ArrayList<>();
            Matcher item = RESOURCE_ITEM.matcher(inSet.group(1));
            while (item.find()) {
                targets.add(new PolicyResource(item.group(1).toUpperCase(), item.group(2)));
            }
            if (!targets.isEmpty()) return List.copyOf(targets);
        }
        // resource is <Type> — any resource of that type.
        Matcher is = RESOURCE_IS.matcher(clean);
        if (is.find()) {
            return List.of(new PolicyResource(is.group(1).toUpperCase(), null));
        }
        // bare, unconstrained resource — any target.
        return List.of(new PolicyResource("ANY", null));
    }

    /**
     * Every action a policy names, the action-side mirror of {@link #extractResources}, for the policy check:
     * {@code action == Action::"a"} ⇒ [a]; {@code action in [Action::"a", Action::"b"]} ⇒ [a, b]; an unconstrained
     * action ⇒ [] (any action). Purely descriptive: never read during a decision, so it can never change one.
     */
    public List<String> extractActions(String policyText) {
        if (policyText == null || policyText.isBlank()) return List.of();
        String clean = policyText.replaceAll("//[^\n]*", "").trim();
        Matcher eq = ACTION_EQ.matcher(clean);
        if (eq.find()) {
            return List.of(eq.group(1));
        }
        Matcher in = ACTION_IN.matcher(clean);
        if (in.find()) {
            List<String> actions = new ArrayList<>();
            Matcher item = ACTION_ITEM.matcher(in.group(1));
            while (item.find()) {
                if (!actions.contains(item.group(1))) actions.add(item.group(1));
            }
            return List.copyOf(actions);
        }
        return List.of();
    }

    /**
     * True when the policy carries a {@code when {...}} or {@code unless {...}} clause — meaning its grant/block
     * is <em>conditional</em> on request context (verification, roles, attributes) rather than unconditional.
     * Used by the CISO Blast-Radius view to flag such edges as CONDITIONAL rather than definitive reach.
     */
    public boolean hasConditions(String policyText) {
        if (policyText == null || policyText.isBlank()) return false;
        // Strip line comments first — same as the evaluator (parsePolicy/extractPrincipal) — so a commented-out
        // "// when { ... }" is not mistaken for a real condition.
        String clean = policyText.replaceAll("//[^\n]*", "");
        return WHEN_BLOCK.matcher(clean).find() || UNLESS_BLOCK.matcher(clean).find();
    }

    /**
     * One condition's answer. Membership and entity tests are always told. A comparison on a value the request doesn't
     * have, or a number comparison on a value that isn't a number, can't be told (engine plan M6): before, it read as
     * false, which let a forbid on a missing value pass.
     */
    private Answer evaluateCondition(Condition cond, EvalContext ctx) {

        if (cond.operator == Condition.Operator.IN_GROUP) {
            // principal in AgentGroup::"<name>" — true iff the caller is a member of that group.
            return Answer.of(ctx.principalGroups.contains(cond.field));
        }

        if (cond.operator == Condition.Operator.IN_SERVER) {
            Object server = ctx.resourceAttrs.get("serverName");
            return Answer.of(server != null && cond.field.equals(String.valueOf(server)));
        }

        if (cond.operator == Condition.Operator.EQ_ENTITY) {
            if (cond.source == Condition.Source.PRINCIPAL) {
                return Answer.of(cond.field.equals(ctx.principalId));
            }
            if (cond.source == Condition.Source.RESOURCE) {
                boolean typeMatch = cond.entityType == null || cond.entityType.equals(ctx.resourceType);
                return Answer.of(typeMatch && cond.field.equals(ctx.resourceId));
            }
            return Answer.FALSE;
        }

        Map<String, Object> attrs = resolveAttrMap(cond.source, ctx);
        Object val = attrs.get(cond.field);
        if (cond.operator == Condition.Operator.HAS) {
            // Always told: a policy written "context has region && context.region == ..." skips a step without the
            // value instead of refusing it, as in Cedar.
            return Answer.of(val != null);
        }
        if (val == null) {
            return new Answer(Truth.MISSING, written(cond), false);
        }

        return switch (cond.operator) {
            case EQ -> Answer.of(String.valueOf(val).equals(cond.value));
            case NEQ -> Answer.of(!String.valueOf(val).equals(cond.value));
            case GT, LT, GTE, LTE -> {
                Long num = toLong(val);
                if (num == null) {
                    yield new Answer(Truth.MISSING, written(cond), true);
                }
                long v = Long.parseLong(cond.value);
                yield Answer.of(switch (cond.operator) {
                    case GT -> num > v;
                    case LT -> num < v;
                    case GTE -> num >= v;
                    default -> num <= v;
                });
            }
            case LIKE -> Answer.of(wildcard(String.valueOf(val), cond.value));
            // On an agent's roles, realm roles, client roles and groups: does the list hold exactly this item. On every
            // other value it stays a text search.
            case CONTAINS -> Answer.of(cond.source == Condition.Source.PRINCIPAL && LIST_DETAILS.contains(cond.field)
                    ? ctx.principalLists.getOrDefault(cond.field, Set.of()).contains(cond.value)
                    : String.valueOf(val).contains(cond.value));
            default -> Answer.FALSE;
        };
    }

    /** A condition's value as a policy writes it, like context.hour. */
    private static String written(Condition cond) {
        return cond.source.name().toLowerCase(Locale.ROOT) + "." + cond.field;
    }

    private Map<String, Object> resolveAttrMap(Condition.Source source, EvalContext ctx) {
        return switch (source) {
            case PRINCIPAL -> ctx.principalAttrs;
            case RESOURCE -> ctx.resourceAttrs;
            case CONTEXT -> ctx.contextAttrs;
        };
    }

    private Long toLong(Object val) {
        if (val == null) return null;
        if (val instanceof Long l) return l;
        if (val instanceof Integer i) return (long) i;
        if (val instanceof Number n) return n.longValue();
        try {
            return Long.parseLong(String.valueOf(val));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** {@code like}: the whole text matches the pattern, where * stands for any run of characters. */
    static boolean wildcard(String text, String pattern) {
        StringBuilder regex = new StringBuilder("^");
        for (char c : pattern.toCharArray()) {
            if (c == '*') {
                regex.append(".*");
            } else if ("\\[]{}()^$.|+?".indexOf(c) >= 0) {
                regex.append('\\').append(c);
            } else {
                regex.append(c);
            }
        }
        regex.append("$");

        try {
            return text.matches(regex.toString());
        } catch (Exception e) {
 log.debug("Cedar: Wildcard pattern match failed: {}", e.getMessage());
            return false;
        }
    }

    private boolean isBusinessHours(LocalDateTime dateTime) {
        DayOfWeek day = dateTime.getDayOfWeek();
        if (day == DayOfWeek.SATURDAY || day == DayOfWeek.SUNDAY) {
            return false;
        }
        LocalTime time = dateTime.toLocalTime();
        return !time.isBefore(LocalTime.of(8, 0)) && time.isBefore(LocalTime.of(18, 0));
    }
}
