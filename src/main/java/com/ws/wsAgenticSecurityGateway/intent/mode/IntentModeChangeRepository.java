package com.ws.wsAgenticSecurityGateway.intent.mode;

import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * The intent state history. Only adds and reads: there is no update or delete here, so code can't rewrite history.
 */
public interface IntentModeChangeRepository extends Repository<IntentModeChangeEntity, UUID> {

    IntentModeChangeEntity save(IntentModeChangeEntity change);

    Optional<IntentModeChangeEntity> findById(UUID id);

    /** Every tenant's latest entry (its highest version). */
    @Query(value = "select distinct on (ws_tenant_name) * from ws_agentic_security.intent_mode_change "
            + "order by ws_tenant_name, to_version desc", nativeQuery = true)
    List<IntentModeChangeEntity> findLatestPerTenant();

    /** A tenant's latest entry (its highest version), if it has any. */
    @Query(value = "select * from ws_agentic_security.intent_mode_change where ws_tenant_name = :tenant "
            + "order by to_version desc limit 1", nativeQuery = true)
    Optional<IntentModeChangeEntity> findLatest(@Param("tenant") String tenant);

    /**
     * A tenant's newest entries, newest first. Newest means the highest version: versions follow the order the changes
     * were stored in, even when several gateways with different clocks share the database, and a starting state stored
     * with the first change in one transaction (same time) still comes before it.
     */
    @Query(value = "select * from ws_agentic_security.intent_mode_change where ws_tenant_name = :tenant "
            + "order by to_version desc limit :limit", nativeQuery = true)
    List<IntentModeChangeEntity> findNewest(@Param("tenant") String tenant, @Param("limit") int limit);

    /** A tenant's entries before a given version, newest first: the next page. */
    @Query(value = "select * from ws_agentic_security.intent_mode_change where ws_tenant_name = :tenant "
            + "and to_version < :version order by to_version desc limit :limit", nativeQuery = true)
    List<IntentModeChangeEntity> findOlder(@Param("tenant") String tenant, @Param("version") long version,
                                           @Param("limit") int limit);
}
