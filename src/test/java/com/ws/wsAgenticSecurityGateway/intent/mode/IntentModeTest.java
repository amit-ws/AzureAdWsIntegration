package com.ws.wsAgenticSecurityGateway.intent.mode;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The intent states a step can run in (M0b): how a setting or a record is read, which state is the stricter, and what
 * each state does with the person's request. Until Watch only exists, the states are Off and On.
 */
class IntentModeTest {

    @Test
    @DisplayName("parsing: trims and ignores case; blank, unknown and not-yet-built states are refused")
    void parse() {
        assertThat(IntentMode.parse("on")).contains(IntentMode.ON);
        assertThat(IntentMode.parse(" OFF ")).contains(IntentMode.OFF);
        assertThat(IntentMode.parse("Off")).contains(IntentMode.OFF);
        assertThat(IntentMode.parse(null)).isEmpty();
        assertThat(IntentMode.parse("  ")).isEmpty();
        assertThat(IntentMode.parse("maybe")).isEmpty();
        assertThat(IntentMode.parse("true")).as("the old switch's words aren't states").isEmpty();
        assertThat(IntentMode.parse("watch")).contains(IntentMode.WATCH);
        assertThat(IntentMode.parse(" Watch_Only ")).contains(IntentMode.WATCH);
        assertThat(IntentMode.parse("watch-only")).contains(IntentMode.WATCH);
        assertThat(IntentMode.parse("watchonly")).isEmpty();
        assertThat(IntentMode.parse("WATCH ONLY")).isEmpty();
    }

    @Test
    @DisplayName("strictness: Off is the least strict; a missing state counts as less strict than any")
    void strictness() {
        assertThat(IntentMode.stricter(IntentMode.OFF, IntentMode.ON)).isEqualTo(IntentMode.ON);
        assertThat(IntentMode.stricter(IntentMode.ON, IntentMode.OFF)).isEqualTo(IntentMode.ON);
        assertThat(IntentMode.stricter(IntentMode.OFF, IntentMode.OFF)).isEqualTo(IntentMode.OFF);
        assertThat(IntentMode.stricter(IntentMode.OFF, IntentMode.WATCH)).isEqualTo(IntentMode.WATCH);
        assertThat(IntentMode.stricter(IntentMode.WATCH, IntentMode.ON)).isEqualTo(IntentMode.ON);
        assertThat(IntentMode.stricter(IntentMode.ON, IntentMode.WATCH)).isEqualTo(IntentMode.ON);
        assertThat(IntentMode.stricter(IntentMode.WATCH, IntentMode.OFF)).isEqualTo(IntentMode.WATCH);
        assertThat(IntentMode.stricter(null, IntentMode.OFF)).isEqualTo(IntentMode.OFF);
        assertThat(IntentMode.stricter(IntentMode.ON, null)).isEqualTo(IntentMode.ON);
        assertThat(IntentMode.stricter(null, null)).isNull();
    }

    @Test
    @DisplayName("Off reads nothing and enforces nothing; On reads the request and its rules count")
    void whatEachStateDoes() {
        assertThat(IntentMode.OFF.readsRequest()).isFalse();
        assertThat(IntentMode.OFF.enforces()).isFalse();
        assertThat(IntentMode.WATCH.readsRequest()).as("Watch only reads the request, as On does").isTrue();
        assertThat(IntentMode.WATCH.enforces()).as("but only Off's decision counts").isFalse();
        assertThat(IntentMode.ON.readsRequest()).isTrue();
        assertThat(IntentMode.ON.enforces()).isTrue();
    }

    @Test
    @DisplayName("records and settings use the lower-case names; the error text lists them")
    void names() {
        assertThat(IntentMode.OFF.wire()).isEqualTo("off");
        assertThat(IntentMode.ON.wire()).isEqualTo("on");
        assertThat(IntentMode.WATCH.wire()).isEqualTo("watch");
        assertThat(IntentMode.choices()).isEqualTo("off, watch or on");
        for (IntentMode m : IntentMode.values()) {
            assertThat(IntentMode.parse(m.wire())).contains(m);
        }
    }

    @Test
    @DisplayName("a step's stamp always has a state and a source; the safe stamp and the approved run's are On")
    void stepModes() {
        assertThat(StepMode.failSafe("t")).isEqualTo(new StepMode("t", IntentMode.ON, 0L, StepMode.Source.FAIL_SAFE));
        assertThat(StepMode.failSafe(null).tenant()).isNull();
        assertThat(StepMode.approvedCard("t", 7L))
                .isEqualTo(new StepMode("t", IntentMode.ON, 7L, StepMode.Source.APPROVED_CARD));
        assertThatThrownBy(() -> new StepMode("t", null, 0L, StepMode.Source.STORED))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new StepMode("t", IntentMode.OFF, 0L, null))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
