package com.ws.wsAgenticSecurityGateway.intent.mode;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Optional;

/**
 * The stored intent state, one row per tenant. The two writing methods run only inside the mode service's own
 * transaction (a change, or writing a tenant's starting value), never on their own.
 */
public interface IntentModeRepository extends JpaRepository<IntentModeEntity, String> {

    /**
     * How many of the two keys the intent state tables rely on exist: the stored state's primary key and the history's
     * one-entry-per-version key. Checked at startup.
     */
    @Query(value = "select (select count(*) from pg_constraint where contype = 'p' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_mode')) "
            + "+ (select count(*) from pg_constraint where conname = 'uk_intent_mode_change_version' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_mode_change'))", nativeQuery = true)
    long countModeKeys();

    /**
     * Writes a tenant's starting value at version 0 unless the tenant already has a row. 1 when it was written, 0 when
     * a row was there (also when another transaction wrote one first: this waits for it, then writes nothing).
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query(value = "insert into ws_agentic_security.intent_mode "
            + "(ws_tenant_name, mode, version, updated_at, updated_by, reason) "
            + "values (:tenant, :mode, 0, :at, 'system', :reason) on conflict (ws_tenant_name) do nothing",
            nativeQuery = true)
    int insertIfAbsent(@Param("tenant") String tenant, @Param("mode") String mode, @Param("at") LocalDateTime at,
                       @Param("reason") String reason);

    /** The tenant's row, locked until the transaction ends, so changes to one tenant's state happen one at a time. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from IntentModeEntity m where m.wsTenantName = :tenant")
    Optional<IntentModeEntity> findForUpdate(@Param("tenant") String tenant);
}
