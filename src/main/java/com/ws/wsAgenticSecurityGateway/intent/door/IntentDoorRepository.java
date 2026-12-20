package com.ws.wsAgenticSecurityGateway.intent.door;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/**
 * The stored doors, one row per tenant and sign-in app. The writing methods run only inside the door registry's own
 * transactions (a change, or storing the default door), never on their own.
 */
public interface IntentDoorRepository extends JpaRepository<IntentDoorEntity, UUID> {

    /**
     * How many of the two keys the door tables rely on exist: one door per tenant and app, and the history's
     * one-entry-per-version key. Checked at startup.
     */
    @Query(value = "select (select count(*) from pg_constraint where conname = 'uk_intent_door_tenant_client' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_door')) "
            + "+ (select count(*) from pg_constraint where conname = 'uk_intent_door_change_version' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_door_change'))", nativeQuery = true)
    long countDoorKeys();

    /**
     * Holds one tenant's door changes to one at a time until the transaction ends, also while the tenant has no door
     * row to lock yet (a gateway with no console app set). Always 1.
     */
    @Query(value = "select count(*) from (select pg_advisory_xact_lock(hashtextextended(:key, 0))) l",
            nativeQuery = true)
    long holdTenantChanges(@Param("key") String key);

    /**
     * Stores a tenant's default door at version 0 unless the tenant already has a row for that app. 1 when it was
     * written, 0 when a row was there (also when another transaction wrote one first: this waits for it, then writes
     * nothing).
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query(value = "insert into ws_agentic_security.intent_door "
            + "(id, ws_tenant_name, client_id, display_name, takes_words, approvals_channel, setting, status, version, "
            + "updated_at, updated_by, reason) "
            + "values (:id, :tenant, :client, :name, true, :client, 'FOLLOW', 'ACTIVE', 0, :at, 'system', :reason) "
            + "on conflict (ws_tenant_name, client_id) do nothing", nativeQuery = true)
    int insertDefaultIfAbsent(@Param("id") UUID id, @Param("tenant") String tenant, @Param("client") String client,
                              @Param("name") String name, @Param("at") LocalDateTime at,
                              @Param("reason") String reason);

    /**
     * Every door of a tenant, locked until the transaction ends, in one order (by id), so changes to one tenant's doors
     * happen one at a time and two changes never wait on each other.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select d from IntentDoorEntity d where d.wsTenantName = :tenant order by d.id")
    List<IntentDoorEntity> findAllForUpdate(@Param("tenant") String tenant);
}
