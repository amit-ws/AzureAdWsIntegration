package com.ws.wsAgenticSecurityGateway.common.crypto;

import ch.qos.logback.classic.pattern.ThrowableProxyConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

/** Writes a log line's exception text with every known tool-server credential replaced (logback.xml binds %ex to it). */
public class MaskedThrowableConverter extends ThrowableProxyConverter {

    @Override
    public String convert(ILoggingEvent event) {
        return KnownSecrets.mask(super.convert(event));
    }
}
