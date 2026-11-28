package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.UUID;

/**
 * A task as read back from the store after its bytes were verified.
 *
 * @param id          the task id
 * @param envelope    the verified, fingerprinted content
 * @param status      ACTIVE, STOPPED or REVOKED
 * @param traceIdHint the trace id it was created under, for linking screens only
 */
public record StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint) {
}
