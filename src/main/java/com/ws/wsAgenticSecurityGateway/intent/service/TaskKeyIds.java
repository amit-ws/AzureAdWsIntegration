package com.ws.wsAgenticSecurityGateway.intent.service;

import java.util.UUID;

/** Which key a task was sealed with (engine plan, build order step 55). */
@FunctionalInterface
public interface TaskKeyIds {

    /**
     * The id of the key the task was sealed with, or null for a task from before keys had ids (the old key). A call's
     * identity in its task is made with this key for the task's whole life, so a call approved before a key rotation
     * is still the same call after it.
     */
    String keyIdOf(UUID taskId);
}
