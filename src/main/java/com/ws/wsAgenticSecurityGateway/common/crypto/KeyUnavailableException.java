package com.ws.wsAgenticSecurityGateway.common.crypto;

/**
 * Something was sealed with a key the gateway doesn't have now: a key of another tenant, one whose root key isn't
 * configured, or the old key when its setting isn't set. What it sealed can't be read or checked, so it's treated as
 * unreadable, never as valid.
 */
public class KeyUnavailableException extends IllegalStateException {

    public KeyUnavailableException(String message) {
        super(message);
    }
}
