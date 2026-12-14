package com.ws.wsAgenticSecurityGateway.protocol.mcp.session;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "ws.gateway.session")
@Data
public class SessionLifecycleProperties {

    private int idleTimeoutMinutes = 30;

    private int reaperIntervalSeconds = 60;

    private boolean reaperEnabled = true;

    /**
     * How often, in seconds, the session door pings every session down its open event stream (engine plan section 19,
     * Step 49); 0 turns it off. A stream with nothing on it is cut by an idle limit along the way (the console's own
     * HTTP client gives up on a stream silent for 5 minutes, a proxy often after 60 seconds), and the library behind
     * the door ended the whole session when its next notice found the stream gone. A client's reply to the ping isn't
     * use of the session: the idle close still counts only the client's own requests.
     */
    private int keepAliveSeconds = 30;

    /**
     * The most sessions one sign-in may hold open at the session door (engine plan section 19, Step 50); 0 sets no
     * limit. A sign-in is the person's or service's identity with the client it signed in through, so a person's
     * console and each agent acting for them count apart. Opening one more closes that sign-in's least recently used
     * session, so a client that opens sessions in a loop can't pile them up.
     */
    private int maxPerSignIn = 10;

    /**
     * How often, in seconds, the session door checks for sessions the MCP library behind it dropped by itself (its
     * event stream couldn't be written) and ends its own record of them (Step 50). A session missing from the library on
     * two checks in a row is ended, so the record goes within two intervals.
     */
    private int libraryCheckSeconds = 5;
}
