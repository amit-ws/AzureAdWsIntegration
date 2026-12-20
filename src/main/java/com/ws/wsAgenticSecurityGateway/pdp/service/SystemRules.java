package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * The gateway's own rules, which the policy service adds to each tenant's view with intent (engine plan M6). They come
 * only from code: a stored policy can't use their ids or names, and they are never stored, edited or switched.
 */
public interface SystemRules extends SystemRulePredicate {

    /**
     * The rules as rows for one tenant ({@code null}: the fallback set), in their order, each marked
     * {@link GatewayPolicyEntity#isSystemRule()}.
     */
    List<GatewayPolicyEntity> compiledRows(String tenant);

    /** How many rules there are: a view with intent must hold them all. */
    int size();

    /** How every id and name kept for these rules starts. */
    String reservedPrefix();

    /** One rule as an admin reads it, or empty when {@code ref} isn't one of them. */
    Optional<Info> info(String ref);

    /**
     * Whether a stored row claims one of these rules' ids or names: its name, its policy id or the id the engine would
     * report it by (ignoring case and spaces). Such a row is never applied.
     */
    default boolean claims(GatewayPolicyEntity p) {
        if (p == null) {
            return false;
        }
        return reserved(p.getPolicyName()) || reserved(p.getCedarPolicyId())
                || reserved(CedarPolicyEngine.reportedId(p.getPolicyText(), p.getPolicyName()));
    }

    private boolean reserved(String id) {
        return id != null && isSystemRule(id.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * A rule in plain words.
     *
     * @param id    the rule's id
     * @param title its title
     * @param asks  true when it asks the person, false when it blocks
     */
    record Info(String id, String title, boolean asks) {
    }
}
