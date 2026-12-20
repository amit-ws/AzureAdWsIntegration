package com.ws.wsAgenticSecurityGateway.intent.door;

import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** The doors' history. Only adds and reads: there is no update or delete here, so code can't rewrite history. */
public interface IntentDoorChangeRepository extends Repository<IntentDoorChangeEntity, UUID> {

    IntentDoorChangeEntity save(IntentDoorChangeEntity change);

    Optional<IntentDoorChangeEntity> findById(UUID id);

    /** Every door's latest entry (its highest version). */
    @Query(value = "select distinct on (door_id) * from ws_agentic_security.intent_door_change "
            + "order by door_id, to_version desc", nativeQuery = true)
    List<IntentDoorChangeEntity> findLatestPerDoor();

    /** The latest entry of each of a tenant's doors. */
    @Query(value = "select distinct on (door_id) * from ws_agentic_security.intent_door_change "
            + "where ws_tenant_name = :tenant order by door_id, to_version desc", nativeQuery = true)
    List<IntentDoorChangeEntity> findLatestPerDoorOf(@Param("tenant") String tenant);

    /** A door's latest entry (its highest version), if it has any. */
    @Query(value = "select * from ws_agentic_security.intent_door_change where door_id = :door "
            + "order by to_version desc limit 1", nativeQuery = true)
    Optional<IntentDoorChangeEntity> findLatest(@Param("door") UUID door);

    /** A door's newest entries, newest (highest version) first. */
    @Query(value = "select * from ws_agentic_security.intent_door_change where door_id = :door "
            + "order by to_version desc limit :limit", nativeQuery = true)
    List<IntentDoorChangeEntity> findNewest(@Param("door") UUID door, @Param("limit") int limit);

    /** A door's entries before a given version, newest first: the next page. */
    @Query(value = "select * from ws_agentic_security.intent_door_change where door_id = :door "
            + "and to_version < :version order by to_version desc limit :limit", nativeQuery = true)
    List<IntentDoorChangeEntity> findOlder(@Param("door") UUID door, @Param("version") long version,
                                           @Param("limit") int limit);
}
