package com.ws.wsAgenticSecurityGateway.orchestration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 13: a running call on In-Flight names the run of the person's request it belongs to. */
class InFlightRunTest {

    @Test
    @DisplayName("the run is kept on the running call, and only on it; a call that ended keeps nothing")
    void runOnTheCall() {
        InFlightRequestRegistry registry = new InFlightRequestRegistry();
        registry.register("corr-1", "broker_place_order", "broker", "place_order", "s-1", "1", "advisor", "1");
        registry.register("corr-2", "alphavantage_GLOBAL_QUOTE", "av", "GLOBAL_QUOTE", "s-1", "2", "advisor", "1");

        registry.updateRun("corr-1", "run-1");
        registry.updateRun("corr-9", "run-9");

        assertThat(registry.getActiveEntries()).filteredOn(e -> "corr-1".equals(e.getCorrelationId()))
                .singleElement().extracting(InFlightRequestRegistry.InFlightEntry::getRunId).isEqualTo("run-1");
        assertThat(registry.getActiveEntries()).filteredOn(e -> "corr-2".equals(e.getCorrelationId()))
                .singleElement().extracting(InFlightRequestRegistry.InFlightEntry::getRunId).isNull();
        assertThat(registry.getActiveEntries()).noneMatch(e -> "run-9".equals(e.getRunId()));

        registry.complete("corr-1");
        registry.updateRun("corr-1", "run-again");
        assertThat(registry.getActiveEntries()).noneMatch(e -> "corr-1".equals(e.getCorrelationId()));
    }

    @Test
    @DisplayName("step 73: a running call names the person's request it is a step of, so a door can tell whether a "
            + "step of an earlier answer is still under way; one that ended or failed no longer counts")
    void requestUnderWay() {
        java.util.UUID first = java.util.UUID.randomUUID();
        java.util.UUID second = java.util.UUID.randomUUID();
        InFlightRequestRegistry registry = new InFlightRequestRegistry();
        registry.register("corr-1", "broker_place_order", "broker", "place_order", "s-1", "1", "advisor", "1");
        registry.register("corr-2", "alphavantage_GLOBAL_QUOTE", "av", "GLOBAL_QUOTE", "s-1", "2", "advisor", "1");
        registry.updateTask("corr-1", first);
        registry.updateTask("corr-9", second); // no such call: nothing is kept

        assertThat(registry.underWay(java.util.List.of(first))).isTrue();
        assertThat(registry.underWay(java.util.List.of(second, first))).isTrue();
        assertThat(registry.underWay(java.util.List.of(second))).isFalse();
        assertThat(registry.underWay(java.util.List.of())).isFalse();
        assertThat(registry.underWay(null)).isFalse();

        registry.complete("corr-1");
        assertThat(registry.underWay(java.util.List.of(first))).isFalse();
        registry.updateTask("corr-2", second);
        assertThat(registry.underWay(java.util.List.of(second))).isTrue();
        registry.fail("corr-2", "timed out");
        assertThat(registry.underWay(java.util.List.of(second))).isFalse();
    }
}
