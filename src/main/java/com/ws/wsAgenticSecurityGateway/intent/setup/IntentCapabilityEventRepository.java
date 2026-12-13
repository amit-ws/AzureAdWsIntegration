package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

/** Every change to a kept item, appended (engine M2). */
public interface IntentCapabilityEventRepository extends JpaRepository<IntentCapabilityEventEntity, UUID> {

    /** One item's changes, newest first, only within its tenant. */
    List<IntentCapabilityEventEntity> findBySnapshotIdAndWsTenantNameOrderByOccurredAtDesc(UUID snapshotId,
                                                                                          String wsTenantName,
                                                                                          Pageable page);

    /** The changes one listing or removal wrote. */
    List<IntentCapabilityEventEntity> findBySyncId(UUID syncId);
}
