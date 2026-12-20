package com.ws.wsAgenticSecurityGateway.audit.service;

/**
 * A record that must be saved before the gateway acts couldn't be saved (build order step 56), so the caller refuses
 * what it was for. The loss is already counted when this is thrown.
 */
public class RecordNotSavedException extends RuntimeException {

    public RecordNotSavedException(String message, Throwable cause) {
        super(message, cause);
    }
}
