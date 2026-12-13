package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Every change to a kept item, appended (engine M2). */
public interface IntentCapabilityEventRepository extends JpaRepository<IntentCapabilityEventEntity, UUID> {

    /** One item's changes, newest first, only within its tenant. */
    List<IntentCapabilityEventEntity> findBySnapshotIdAndWsTenantNameOrderByOccurredAtDesc(UUID snapshotId,
                                                                                          String wsTenantName,
                                                                                          Pageable page);

    /** The changes one listing or removal wrote. */
    List<IntentCapabilityEventEntity> findBySyncId(UUID syncId);

    /** One change, only within its tenant. */
    Optional<IntentCapabilityEventEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /**
     * A tenant's changes, newest first (ties by id, so a page ends at a fixed place), of one type or any
     * ({@code anyType}), of one owner or any ({@code anyOwner}), and only those after a position in that order
     * ({@code fromStart} false: older than {@code beforeAt}, or as old with a smaller id). Every value is given, also
     * when its switch makes it unused, so the database never meets an untyped empty value.
     */
    @Query("select e from IntentCapabilityEventEntity e where e.wsTenantName = :tenant "
            + "and (:anyType = true or e.eventType = :type) "
            + "and (:anyOwner = true or (e.protocol = :protocol and e.ownerName = :owner)) "
            + "and (:fromStart = true or e.occurredAt < :beforeAt or (e.occurredAt = :beforeAt and e.id < :beforeId)) "
            + "order by e.occurredAt desc, e.id desc")
    List<IntentCapabilityEventEntity> page(@Param("tenant") String tenant, @Param("anyType") boolean anyType,
                                           @Param("type") String type, @Param("anyOwner") boolean anyOwner,
                                           @Param("protocol") String protocol, @Param("owner") String owner,
                                           @Param("fromStart") boolean fromStart,
                                           @Param("beforeAt") LocalDateTime beforeAt,
                                           @Param("beforeId") UUID beforeId, Pageable page);

    /** How many changes of each type a tenant keeps, of one owner or any: type, count. */
    @Query("select e.eventType, count(e) from IntentCapabilityEventEntity e where e.wsTenantName = :tenant "
            + "and (:anyOwner = true or (e.protocol = :protocol and e.ownerName = :owner)) group by e.eventType")
    List<Object[]> countByType(@Param("tenant") String tenant, @Param("anyOwner") boolean anyOwner,
                               @Param("protocol") String protocol, @Param("owner") String owner);
}
