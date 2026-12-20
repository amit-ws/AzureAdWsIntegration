package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * The time targets of the tenant's review queues (build order step 42): each server's or agent's queue has a number of
 * days an admin has to review a draft after the gateway writes it, set per queue or the gateway's default, so a large
 * server's onboarding is a bounded review with due dates.
 */
@Component
public class ReviewTargets {

    public static final int MIN_DAYS = 1;
    public static final int MAX_DAYS = 90;
    /** The default when the setting is missing or out of range. */
    static final int FALLBACK_DAYS = 7;

    private final IntentReviewTargetRepository rows;
    private final IntentProperties properties;

    public ReviewTargets(IntentReviewTargetRepository rows, IntentProperties properties) {
        this.rows = rows;
        this.properties = properties;
    }

    /** The gateway's default, for a queue without a target of its own. */
    public int defaultDays() {
        int days = properties == null || properties.getSetup() == null ? FALLBACK_DAYS
                : properties.getSetup().getReviewDays();
        return days < MIN_DAYS || days > MAX_DAYS ? FALLBACK_DAYS : days;
    }

    /** The tenant's own targets, by {@link #key}. */
    public Map<String, IntentReviewTargetEntity> byQueue(String tenant) {
        Map<String, IntentReviewTargetEntity> out = new HashMap<>();
        for (IntentReviewTargetEntity t : rows.findByWsTenantName(tenant)) {
            out.put(key(t.getProtocol(), t.getOwnerName()), t);
        }
        return out;
    }

    public static String key(String protocol, String owner) {
        return protocol + "|" + owner;
    }

    /** When a draft written at this time is due, under a target of this many days. */
    public static LocalDateTime due(LocalDateTime written, int days) {
        return written == null ? null : written.plusDays(days);
    }

    /** Sets a queue's target, replacing its earlier one. The caller checked the values. */
    @Transactional
    public IntentReviewTargetEntity set(String tenant, String protocol, String owner, int days, String actor,
                                        String actorSub, LocalDateTime at) {
        IntentReviewTargetEntity t = rows.findFirstByWsTenantNameAndProtocolAndOwnerName(tenant, protocol, owner)
                .orElseGet(() -> IntentReviewTargetEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant)
                        .protocol(protocol).ownerName(owner).build());
        t.setDays(days);
        t.setSetBy(actor);
        t.setSetBySub(actorSub);
        t.setSetAt(at);
        return rows.saveAndFlush(t);
    }
}
