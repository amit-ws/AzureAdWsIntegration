package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Whether the gateway keeps what tool servers and agents declare: only when the setup setting and the background jobs
 * are both on. Test boots turn both off, so no test boot writes these records (a test that means to sets both on, on a
 * throwaway database). Read once at startup.
 */
@Component
public class SetupGate {

    private final boolean open;

    @Autowired
    public SetupGate(IntentProperties properties) {
        this(properties.getSetup() != null && properties.getSetup().isEnabled(), properties.isBackgroundJobs());
    }

    SetupGate(boolean setupEnabled, boolean backgroundJobs) {
        this.open = setupEnabled && backgroundJobs;
    }

    /** True when declarations are kept. */
    public boolean isOpen() {
        return open;
    }
}
