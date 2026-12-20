package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Hold keys for tests whose tasks aren't stored (build order step 55). */
public final class TestHoldKeys {

    private TestHoldKeys() {
    }

    /**
     * Hold keys where each task is sealed with the tenant's key that was active when the task was first used, and
     * keeps it, as a stored task does: a rotation doesn't change the identity of a task's calls.
     */
    public static HoldKeys of(SecretCryptoService crypto, String tenant) {
        Map<UUID, String> taskKeys = new ConcurrentHashMap<>();
        return new HoldKeys(crypto, task -> taskKeys.computeIfAbsent(task, t -> crypto.activeKeyId(tenant)));
    }
}
