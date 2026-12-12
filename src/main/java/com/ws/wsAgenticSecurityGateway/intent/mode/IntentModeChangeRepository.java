package com.ws.wsAgenticSecurityGateway.intent.mode;

import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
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

    /** A tenant's newest entries, newest first. */
    @Query(value = "select * from ws_agentic_security.intent_mode_change where ws_tenant_name = :tenant "
            + "order by changed_at desc, id desc limit :limit", nativeQuery = true)
    List<IntentModeChangeEntity> findNewest(@Param("tenant") String tenant, @Param("limit") int limit);

    /** A tenant's entries older than a given one (by time, then id), newest first: the next page. */
    @Query(value = "select * from ws_agentic_security.intent_mode_change where ws_tenant_name = :tenant "
            + "and (changed_at, id) < (:changedAt, :id) order by changed_at desc, id desc limit :limit",
            nativeQuery = true)
    List<IntentModeChangeEntity> findOlder(@Param("tenant") String tenant, @Param("changedAt") LocalDateTime changedAt,
                                           @Param("id") UUID id, @Param("limit") int limit);
}
