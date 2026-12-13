package com.ws.wsAgenticSecurityGateway.common.crypto;

import ch.qos.logback.classic.pattern.MessageConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

/** Writes a log line's message with every known tool-server credential replaced (logback.xml binds %msg to it). */
public class MaskedMessageConverter extends MessageConverter {

    @Override
    public String convert(ILoggingEvent event) {
        return KnownSecrets.mask(super.convert(event));
    }
}
