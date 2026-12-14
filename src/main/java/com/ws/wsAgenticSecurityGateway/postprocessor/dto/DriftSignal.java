package com.ws.wsAgenticSecurityGateway.postprocessor.dto;

import java.util.List;

/**
 * A drift alert: a capability whose sensitivity ESCALATED in the recent window versus its earlier baseline —
 * e.g. a tool that used to return PUBLIC now returns RESTRICTED. A possible leak, misconfiguration, or compromise.
 *
 * @param producer       the tool's server / the agent
 * @param capabilityName the capability that drifted
 * @param baselinePeak   the highest sensitivity seen before the window (its "normal")
 * @param recentPeak     the highest sensitivity seen in the recent window (now higher)
 * @param recentCount    how many recent responses were at the elevated level
 * @param addedChecks    when the rise comes only from checks the gateway added after the baseline was read, their
 *                       descriptions: the gateway reads more, and the tool's replies may not have changed. Empty
 *                       otherwise.
 * @param readsMore      the baseline was read when the gateway read less of this kind's answers, and every recent
 *                       answer at the raised level was read in full: the rise may come from what the gateway now
 *                       reads, not from a change in the tool
 * @param readsMoreOf    when {@code readsMore}, the kind whose answers the gateway now reads more of: "TOOL" for a
 *                       tool's answers, "SKILL" for another agent's replies; null otherwise
 */
public record DriftSignal(
        String producer,
        String capabilityName,
        String baselinePeak,
        String recentPeak,
        long recentCount,
        List<String> addedChecks,
        boolean readsMore,
        String readsMoreOf) {

    public DriftSignal {
        addedChecks = addedChecks == null ? List.of() : List.copyOf(addedChecks);
        readsMoreOf = readsMore ? readsMoreOf : null;
    }

    /** A drift alert without the reads-more note. */
    public DriftSignal(String producer, String capabilityName, String baselinePeak, String recentPeak,
                       long recentCount, List<String> addedChecks) {
        this(producer, capabilityName, baselinePeak, recentPeak, recentCount, addedChecks, false, null);
    }

    /** A drift alert whose reads-more note names no kind. */
    public DriftSignal(String producer, String capabilityName, String baselinePeak, String recentPeak,
                       long recentCount, List<String> addedChecks, boolean readsMore) {
        this(producer, capabilityName, baselinePeak, recentPeak, recentCount, addedChecks, readsMore, null);
    }
}
