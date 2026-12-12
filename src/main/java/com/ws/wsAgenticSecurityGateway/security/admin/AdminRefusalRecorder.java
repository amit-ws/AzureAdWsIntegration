package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Records refused admin calls, counted rather than one record per call: one record per reason, caller address,
 * tenant and minute, with how many calls it covers. A burst of bad calls (someone guessing, a page left open on an
 * expired sign-in) then makes a handful of records, not thousands.
 *
 * <p>A refusal goes in a tenant's log only when the tenant comes from a sign-in the gateway verified (a person of
 * that tenant who isn't an admin, whose account is blocked, or whose sign-in is too old). A call with no sign-in, or
 * one that couldn't be verified, says nothing trustworthy about a tenant, so it goes in the gateway's own log: a
 * request header must never let anyone write into another tenant's log.
 *
 * <p>A minute is written once it has ended, and whatever is still counted is written when the gateway stops. At most
 * {@value #MAX_KEPT} reason-address-minute groups are kept at once; past that, new addresses are counted together.
 */
@Component
public class AdminRefusalRecorder {

    static final int MAX_KEPT = 10_000;
    static final String MANY_ADDRESSES = "(many addresses)";

    private record Group(AdminRefusal reason, String address, String tenant, long minute) {
    }

    private final GatewayAuditService audit;
    private final Clock clock;
    private final Map<Group, Integer> counts = new ConcurrentHashMap<>();

    @Autowired
    public AdminRefusalRecorder(GatewayAuditService audit) {
        this(audit, Clock.systemUTC());
    }

    AdminRefusalRecorder(GatewayAuditService audit, Clock clock) {
        this.audit = audit;
        this.clock = clock;
    }

    /** Count one refused call that no verified sign-in ties to a tenant (it goes in the gateway's own log). */
    public void refused(AdminRefusal reason, String address) {
        refused(reason, address, null);
    }

    /**
     * Count one refused call.
     *
     * @param tenant the tenant of the sign-in the gateway verified, or null when there was none
     */
    public void refused(AdminRefusal reason, String address, String tenant) {
        if (reason == null) {
            return;
        }
        long minute = minute(clock.instant());
        String from = address == null || address.isBlank() ? "unknown" : cut(address, 64);
        String of = tenant == null || tenant.isBlank() ? null : tenant.trim();
        Group group = new Group(reason, from, of, minute);
        if (counts.size() >= MAX_KEPT && !counts.containsKey(group)) {
            group = new Group(reason, MANY_ADDRESSES, of, minute);
        }
        counts.merge(group, 1, Integer::sum); // atomic per group: a count is never lost to a concurrent write
    }

    /** Write the minutes that have ended. */
    @Scheduled(fixedDelay = 30_000, initialDelay = 30_000)
    public void writeEndedMinutes() {
        writeBefore(minute(clock.instant()));
    }

    /** Write everything still counted (the gateway is stopping). */
    @PreDestroy
    public void writeAll() {
        writeBefore(Long.MAX_VALUE);
    }

    void writeBefore(long minute) {
        for (Group group : counts.keySet()) {
            if (group.minute() >= minute) {
                continue;
            }
            Integer count = counts.remove(group); // a refusal counted after this starts a new group, written next time
            if (count != null && count > 0) {
                audit.auditAdminCallRefused(group.reason().name(), group.reason().recorded(), group.address(),
                        Instant.ofEpochSecond(group.minute() * 60), count, group.tenant());
            }
        }
    }

    /** How many groups are waiting to be written (for tests). */
    int waiting() {
        return counts.size();
    }

    private static long minute(Instant at) {
        return Math.floorDiv(at.getEpochSecond(), 60);
    }

    private static String cut(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }
}
