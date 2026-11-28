package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.UUID;

/**
 * The reference that is sealed into every token the gateway issues for a task (piece 6): its id and fingerprint.
 * A step can only use a task whose fingerprint in the token matches the stored one.
 */
public record TaskRef(UUID id, String s256) {
}
