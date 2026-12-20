package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Says so at start when a log that would write whole messages is turned up to debug (build order step 58; CWE-532). The
 * tool library writes every message it sends and receives at debug level, a call's inputs and a tool's whole reply
 * included, and so do the gateway's own message transports when their debug lines are on (they write sizes only now,
 * but the library can't be changed). The gateway ships with these at INFO; this only warns, since an operator may turn
 * one up on purpose to look into a fault.
 */
@Slf4j
@Component
public class MessageLogLevelCheck {

    /** The logs that write whole messages at debug level. */
    static final List<String> MESSAGE_LOGS = List.of("io.modelcontextprotocol", "io.modelcontextprotocol.spec",
            "io.modelcontextprotocol.server", "io.modelcontextprotocol.client");

    @EventListener(ApplicationReadyEvent.class)
    public void check() {
        List<String> on = turnedUp();
        if (!on.isEmpty()) {
            log.warn("These logs are set to debug and write whole messages, with call inputs and tool replies, to the "
                    + "log: {}. Set them back to INFO when you're done (logging.level.<name>: INFO).", on);
        }
    }

    /** The message logs set to debug or finer; a part of one already named isn't named again. */
    static List<String> turnedUp() {
        List<String> on = new ArrayList<>();
        for (String name : MESSAGE_LOGS) {
            boolean underNamed = on.stream().anyMatch(parent -> name.startsWith(parent + "."));
            Logger logger = LoggerFactory.getLogger(name);
            if (!underNamed && logger.isDebugEnabled()) {
                on.add(name);
            }
        }
        return on;
    }
}
