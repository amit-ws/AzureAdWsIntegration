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
    /**
     * A chain store (build order step 70) over an in-memory hold table, each request's chain made with the same key
     * {@code keys} gives its calls.
     */
    public static GrantChainStore chains(java.util.Map<UUID, com.ws.wsAgenticSecurityGateway.intent.entity
            .IntentHoldEntity> rows, SecretCryptoService crypto, HoldKeys keys) {
        return InMemoryGrantRows.store(rows, crypto, keys.tasks());
    }

    public static HoldKeys of(SecretCryptoService crypto, String tenant) {
        Map<UUID, String> taskKeys = new ConcurrentHashMap<>();
        return new HoldKeys(crypto, task -> taskKeys.computeIfAbsent(task, t -> crypto.activeKeyId(tenant)));
    }
}
