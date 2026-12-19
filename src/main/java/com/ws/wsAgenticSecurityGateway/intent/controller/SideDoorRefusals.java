package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Keeps refused dashboard calls from flooding the records (Step 51). The first refusal from a caller in a minute gets
 * its own full record and a warning in the log; the rest of that minute's refusals like it are counted, and written as
 * one record once the minute has ended ("12 more refused like this"), naming a few of the tools or resources asked for.
 * A script calling in a loop then leaves two records a minute rather than one a call, which could fill the records
 * (each refusal had been one record and one warning). This is how system logs hold repeated messages ("last message
 * repeated N times").
 *
 * <p>Refusals are counted together when they come from the same tenant, the same address and are for the same thing
 * (a tool run, a resource read or another action). At most {@value #MAX_KEPT} groups are kept at once; past that, new
 * addresses are counted together. Whatever is still counted is written when the gateway stops.
 */
@Component
public class SideDoorRefusals {

    static final int MAX_KEPT = 10_000;
    /** How many of the names asked for a summary record lists. */
    static final int EXAMPLES = 5;
    static final String MANY_ADDRESSES = "(many addresses)";

    private record Group(String tenant, String address, String capabilityType, String operation, long minute) {
    }

    /** The repeats of a group's first refusal, counted until its minute is written. */
    private static final class Repeats {
        private int count;
        private final Set<String> examples = new LinkedHashSet<>();

        private void add(String example) {
            count++;
            if (example != null && examples.size() < EXAMPLES) {
                examples.add(example);
            }
        }
    }

    private final GatewayAuditService audit;
    private final Clock clock;
    private final Map<Group, Repeats> groups = new ConcurrentHashMap<>();

    @Autowired
    public SideDoorRefusals(GatewayAuditService audit) {
        this(audit, Clock.systemUTC());
    }

    SideDoorRefusals(GatewayAuditService audit, Clock clock) {
        this.audit = audit;
        this.clock = clock;
    }

    /**
     * Counts one refused dashboard call.
     *
     * @param capabilityType TOOL, RESOURCE, or {@code null} for another action
     * @param operation      what was refused (tools/call, resources/read, or the action)
     * @param example        the tool or resource asked for, as {@code server/name} ({@code null} when none)
     * @return whether it is the first such refusal from this caller this minute, which gets its own record and warning
     */
    public boolean refused(String tenant, String address, String capabilityType, String operation, String example) {
        long minute = Math.floorDiv(clock.instant().getEpochSecond(), 60);
        String from = address == null || address.isBlank() ? "unknown" : cut(address, 64);
        String of = tenant == null || tenant.isBlank() ? null : tenant.trim();
        String op = operation == null ? "" : cut(operation, 64);
        Group group = new Group(of, from, capabilityType, op, minute);
        if (groups.size() >= MAX_KEPT && !groups.containsKey(group)) {
            group = new Group(of, MANY_ADDRESSES, capabilityType, op, minute);
        }
        boolean[] first = {false};
        String named = example == null ? null : cut(example, 200);
        groups.compute(group, (g, repeats) -> {   // atomic per group: no repeat is lost to a concurrent write
            if (repeats == null) {
                first[0] = true;
                return new Repeats();
            }
            repeats.add(named);
            return repeats;
        });
        return first[0];
    }

    /** Writes the repeats of the minutes that have ended. */
    @Scheduled(fixedDelay = 30_000, initialDelay = 30_000)
    public void writeEndedMinutes() {
        writeBefore(Math.floorDiv(clock.instant().getEpochSecond(), 60));
    }

    /** Writes everything still counted (the gateway is stopping). */
    @PreDestroy
    public void writeAll() {
        writeBefore(Long.MAX_VALUE);
    }

    void writeBefore(long minute) {
        for (Group group : groups.keySet()) {
            if (group.minute() >= minute) {
                continue;
            }
            // Removed whole: a refusal counted after this starts a new group, so this one no longer changes.
            Repeats repeats = groups.remove(group);
            if (repeats != null && repeats.count > 0) {
                List<String> examples = new ArrayList<>(repeats.examples);
                audit.auditIntentSideDoorRepeats(group.tenant(), group.capabilityType(), group.operation(),
                        group.address(), Instant.ofEpochSecond(group.minute() * 60), repeats.count, examples);
            }
        }
    }

    /** How many groups are waiting to be written (for tests). */
    int waiting() {
        return groups.size();
    }

    private static String cut(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }
}
