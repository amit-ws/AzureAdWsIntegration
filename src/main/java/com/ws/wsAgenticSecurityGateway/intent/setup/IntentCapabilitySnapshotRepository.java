package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** The kept rows of what servers and agents declare (engine M2). */
public interface IntentCapabilitySnapshotRepository extends JpaRepository<IntentCapabilitySnapshotEntity, UUID> {

    /** Every row of one owner, any status. */
    List<IntentCapabilitySnapshotEntity> findByWsTenantNameAndProtocolAndOwnerName(String wsTenantName,
                                                                                   String protocol,
                                                                                   String ownerName);

    /** One row, only within its tenant. */
    Optional<IntentCapabilitySnapshotEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /** A tenant's rows published under these names, any owner and status. */
    List<IntentCapabilitySnapshotEntity> findByWsTenantNameAndPublishedNameIn(String wsTenantName,
                                                                              Collection<String> publishedNames);

    /**
     * Per owner and status, how many declared items a tenant keeps: protocol, owner, status, count. The owner's own
     * row (its server or card) isn't an item: it counts 0, so an owner with no items is still listed.
     */
    @Query("select s.protocol, s.ownerName, s.status, "
            + "sum(case when s.kind = 'SERVER' or s.kind = 'CARD' then 0 else 1 end) "
            + "from IntentCapabilitySnapshotEntity s "
            + "where s.wsTenantName = :tenant group by s.protocol, s.ownerName, s.status")
    List<Object[]> countByOwnerAndStatus(@Param("tenant") String tenant);

    /** The kept items of these kinds in this status, of every server and agent of a tenant. */
    List<IntentCapabilitySnapshotEntity> findByWsTenantNameAndKindInAndStatus(String wsTenantName,
                                                                              Collection<String> kinds, String status);

    /**
     * Where each of the tenant's servers and agents was when its items were last kept: protocol, owner name and address
     * fingerprint, once per distinct address among its listed items (build order step 35).
     */
    @Query("select distinct s.protocol, s.ownerName, s.endpointS256 from IntentCapabilitySnapshotEntity s "
            + "where s.wsTenantName = :tenant and s.status = 'ACTIVE'")
    List<Object[]> ownerAddresses(@Param("tenant") String tenant);

    /**
     * The servers and agents of a tenant that still have an item not marked removed: protocol and owner name (the
     * nightly check marks removed those whose settings are gone, engine plan Step 40).
     */
    @Query("select distinct s.protocol, s.ownerName from IntentCapabilitySnapshotEntity s "
            + "where s.wsTenantName = :tenant and s.status <> 'REMOVED'")
    List<Object[]> ownersNotRemoved(@Param("tenant") String tenant);

    /** Every tenant with kept declarations. */
    @Query("select distinct s.wsTenantName from IntentCapabilitySnapshotEntity s")
    List<String> findTenants();

    /** How many of the three unique keys exist (3 when the tables were created correctly). */
    @Query(value = "select (select count(*) from pg_constraint where conname = 'uk_intent_capability_snapshot_key' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_capability_snapshot')) "
            + "+ (select count(*) from pg_constraint where conname = 'uk_intent_capability_definition_declared' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_capability_definition')) "
            + "+ (select count(*) from pg_constraint where conname = 'uk_intent_capability_result_check_pin' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_capability_result_check'))", nativeQuery = true)
    long countSetupKeys();
}
