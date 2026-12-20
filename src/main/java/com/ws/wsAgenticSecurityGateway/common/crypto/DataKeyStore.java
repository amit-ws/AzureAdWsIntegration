package com.ws.wsAgenticSecurityGateway.common.crypto;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * Where the wrapped data keys are kept. Each change commits on its own, whatever transaction the caller is in, so a
 * key made in the middle of saving something is kept even if that save fails, and a race between two gateways for a
 * tenant's first key ends with one key.
 */
public interface DataKeyStore {

    /** Every stored key, of every tenant. */
    List<DataKeyEntity> all();

    Optional<DataKeyEntity> byId(String id);

    /** The tenant's ACTIVE key. */
    Optional<DataKeyEntity> active(String tenant);

    /** The tenant's keys, newest first. */
    List<DataKeyEntity> ofTenant(String tenant);

    /**
     * Stores the tenant's first ACTIVE key. Throws {@link ActiveKeyTakenException} when the tenant already has one
     * (another start or request made it first).
     */
    void insertActive(DataKeyEntity key);

    /**
     * Retires the tenant's ACTIVE key {@code currentId} and stores {@code next} as the ACTIVE one, together. Throws
     * {@link ActiveKeyTakenException} when {@code currentId} is no longer the ACTIVE key (another rotation won).
     */
    void rotate(String tenant, String currentId, DataKeyEntity next, LocalDateTime at, String by);

    /** Stores a key wrapped again by a new root. */
    void rewrap(String id, String wrapped, String rootKeyId, LocalDateTime at);

    /** Whether the one-ACTIVE-key-per-tenant rule is in force in the store. */
    boolean enforcesOneActive();

    /** The tenant's ACTIVE key changed under this call; read it again. */
    final class ActiveKeyTakenException extends RuntimeException {
        public ActiveKeyTakenException(String message) {
            super(message);
        }
    }
}
