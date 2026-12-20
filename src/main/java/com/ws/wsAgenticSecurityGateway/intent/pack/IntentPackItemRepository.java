package com.ws.wsAgenticSecurityGateway.intent.pack;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.UUID;

/**
 * The stored config pack items, one row per tenant, door, section and key. The writing methods run only inside the
 * pack store's own transactions, never on their own.
 */
public interface IntentPackItemRepository extends JpaRepository<IntentPackItemEntity, UUID> {

    /** How many of the one key the pack table relies on exist (one item per tenant, door, section and key). */
    @Query(value = "select count(*) from pg_constraint where conname = 'uk_intent_pack_item_door_key' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_pack_item')", nativeQuery = true)
    long countPackKeys();

    /**
     * Holds one tenant's pack changes to one at a time until the transaction ends, also while the tenant has no item
     * row to lock yet. Always 1.
     */
    @Query(value = "select count(*) from (select pg_advisory_xact_lock(hashtextextended(:key, 0))) l",
            nativeQuery = true)
    long holdTenantChanges(@Param("key") String key);

    /** Every item of a tenant, in every state, in one order. */
    @Query("select i from IntentPackItemEntity i where i.wsTenantName = :tenant order by i.doorClientId, i.section, "
            + "i.itemKey")
    List<IntentPackItemEntity> findByTenant(@Param("tenant") String tenant);

    /** Every item of one door, in every state. */
    @Query("select i from IntentPackItemEntity i where i.wsTenantName = :tenant and i.doorClientId = :door "
            + "order by i.section, i.itemKey")
    List<IntentPackItemEntity> findByDoor(@Param("tenant") String tenant, @Param("door") String door);

    /** The tenants with at least one approved item: the ones whose items the upkeep checks. */
    @Query("select distinct i.wsTenantName from IntentPackItemEntity i where i.status = 'APPROVED'")
    List<String> tenantsWithApproved();
}
