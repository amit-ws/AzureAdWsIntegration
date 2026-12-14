package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyActivityReport;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyActivityReport.PolicyActivity;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyActivityReport.Summary;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds the CISO Policy-Activity report by merging the policy catalog ({@code gateway_policy}) with the decision
 * ledger ({@code pdp_audit_log}). Every number is real: per-policy allow/deny/last-fired come from the ledger
 * (multi-policy decisions split so each contributing policy is counted), and a "dead" policy is simply a catalog
 * entry the ledger never attributed a decision to. A step held for the person's approval is counted as held, never as
 * denied, and the run of one the person approved once, as an approved run. Read-only — this never participates in a
 * decision.
 */
@Service
@Slf4j
public class PolicyActivityService {

    private final PdpAuditLogRepository pdpRepo;
    private final PolicyService policyService;

    /** The gateway's own intent rules: they decide but are never stored, so the roll-up names them apart. */
    private IntentRuleSet intentRules;

    public PolicyActivityService(PdpAuditLogRepository pdpRepo, PolicyService policyService) {
        this.pdpRepo = pdpRepo;
        this.policyService = policyService;
    }

    @Autowired(required = false)
    public void setIntentRuleSet(IntentRuleSet intentRules) {
        this.intentRules = intentRules;
    }

    /** Per-policy activity + tenant coverage for the caller's tenant. */
    public PolicyActivityReport getPolicyActivity() {
        String tenant = TenantContext.get();

        // Ledger aggregates, keyed by cedar policy id.
        Map<String, long[]> counts = new HashMap<>();          // id -> [evaluations, allows, denies, held, approved runs]
        Map<String, LocalDateTime> lastFired = new HashMap<>();
        for (Object[] row : pdpRepo.aggregatePolicyActivity(tenant)) {
            String id = (String) row[0];
            counts.put(id, new long[]{ asLong(row[1]), asLong(row[2]), asLong(row[3]), asLong(row[5]), asLong(row[6]) });
            lastFired.put(id, asDateTime(row[4]));
        }

        // Merge against the full catalog so policies with zero activity surface as "dead".
        List<GatewayPolicyEntity> policies = policyService.getAllPolicies(); // tenant-scoped
        List<PolicyActivity> items = new ArrayList<>(policies.size());
        for (GatewayPolicyEntity p : policies) {
            long[] c = counts.get(p.getCedarPolicyId());
            boolean dead = (c == null);
            items.add(new PolicyActivity(
                    p.getPolicyName(),
                    p.getCedarPolicyId(),
                    p.getEffect(),
                    Boolean.TRUE.equals(p.getEnabled()),
                    dead ? 0L : c[0],
                    dead ? 0L : c[1],
                    dead ? 0L : c[2],
                    dead ? 0L : c[3],
                    dead ? 0L : c[4],
                    dead ? null : lastFired.get(p.getCedarPolicyId()),
                    dead));
        }
        // Most-active first; dead ones sink to the bottom; ties broken by name for a stable order.
        items.sort(Comparator
                .comparingLong(PolicyActivity::evaluations).reversed()
                .thenComparing(pa -> pa.policyName() == null ? "" : pa.policyName()));

        int deadCount = (int) items.stream().filter(PolicyActivity::dead).count();

        // [total, allowed, denied, held, approved runs, by your policies, by intent rules, by removed policies, none]
        long[] cov = coverage(tenant);
        Summary summary = new Summary(
                policies.size(),
                policies.size() - deadCount,
                deadCount,
                cov[0], cov[1], cov[2], cov[3], cov[4],
                cov[5] + cov[6] + cov[7], cov[8],
                cov[5], cov[6], cov[7], cov[8]);

        return new PolicyActivityReport(items, summary);
    }

    private long[] coverage(String tenant) {
        String rules = intentRules == null ? "" : String.join(",", intentRules.compiledRows(tenant).stream()
                .map(GatewayPolicyEntity::getCedarPolicyId).toList());
        List<Object[]> rows = pdpRepo.policyReportCoverage(tenant, rules);
        long[] out = new long[9];
        if (rows == null || rows.isEmpty() || rows.get(0) == null) {
            return out;
        }
        Object[] r = rows.get(0);
        for (int i = 0; i < out.length && i < r.length; i++) {
            out[i] = asLong(r[i]);
        }
        return out;
    }

    /** Native COUNT/aggregates come back as Long or BigInteger depending on the driver — normalise defensively. */
    private static long asLong(Object o) {
        return (o instanceof Number n) ? n.longValue() : 0L;
    }

    /** MAX(timestamp) arrives as {@link java.sql.Timestamp} (native) or {@link LocalDateTime} — accept either. */
    private static LocalDateTime asDateTime(Object o) {
        if (o == null) return null;
        if (o instanceof LocalDateTime ldt) return ldt;
        if (o instanceof java.sql.Timestamp ts) return ts.toLocalDateTime();
        return null;
    }
}
