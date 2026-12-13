package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.SharedDevDatabaseTest;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The setup records are written only when the setting and the background jobs are both on; test boots keep it off. */
class SetupGateTest {

    @Test
    void openOnlyWhenBothAreOn() {
        assertThat(new SetupGate(true, true).isOpen()).isTrue();
        assertThat(new SetupGate(true, false).isOpen()).isFalse();
        assertThat(new SetupGate(false, true).isOpen()).isFalse();
        assertThat(new SetupGate(false, false).isOpen()).isFalse();
    }

    @Test
    void readsTheSettings() {
        IntentProperties p = new IntentProperties();
        assertThat(new SetupGate(p).isOpen()).as("both on by default").isTrue();
        p.getSetup().setEnabled(false);
        assertThat(new SetupGate(p).isOpen()).isFalse();
        p.getSetup().setEnabled(true);
        p.setBackgroundJobs(false);
        assertThat(new SetupGate(p).isOpen()).isFalse();
    }

    @Test
    void bothTestBootsKeepItOff() {
        for (Class<?> boot : List.of(SharedDevDatabaseTest.class, ThrowawayDatabaseTest.class)) {
            List<String> props = List.of(boot.getAnnotation(SpringBootTest.class).properties());
            assertThat(props).as(boot.getSimpleName())
                    .contains("ws.gateway.intent.setup.enabled=false", "ws.gateway.intent.background-jobs=false");
        }
    }
}
