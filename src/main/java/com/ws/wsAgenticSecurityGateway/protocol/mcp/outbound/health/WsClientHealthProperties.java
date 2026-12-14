package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "ws.gateway.southbound")
@Data
public class WsClientHealthProperties {

    private int healthCheckIntervalSeconds = 120;

    private boolean healthCheckEnabled = true;

    /** Whether the gateway reconnects a tool server it lost, by itself (engine plan section 19, Step 50). */
    private boolean autoReconnect = true;

    /** Failed tries after which the gateway stops and waits for an admin; 0 keeps trying, the default (Step 50). */
    private int maxReconnectAttempts = 0;

    /** The wait after the first failed try; it doubles after each failure, with some randomness, up to the most below. */
    private int reconnectInitialDelaySeconds = 2;

    /** The longest wait between two tries. */
    private int reconnectMaxDelaySeconds = 300;

    /**
     * How long a call whose session the tool server forgot waits for the gateway to reconnect before it is answered
     * "not sent". The call is then sent once more on the new session.
     */
    private int reconnectWaitSeconds = 15;

    /**
     * Whether the regular check sends the protocol's own ping (not a tool call) to a tool server that has been quiet
     * for a whole interval, so a server that restarted or went away is found before the next call needs it.
     */
    private boolean pingWhenIdle = true;

    /** How long a ping may take before the server counts as not answering. */
    private int pingTimeoutSeconds = 10;

    /**
     * How long the gateway's start waits for its tool servers before it opens its doors (Step 50). Servers still
     * connecting then finish in the background; one that can't be reached is tried again by itself. 0 doesn't wait.
     */
    private int startupWaitSeconds = 10;
}
