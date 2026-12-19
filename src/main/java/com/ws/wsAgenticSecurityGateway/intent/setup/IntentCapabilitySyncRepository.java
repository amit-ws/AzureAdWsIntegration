package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Every listing kept or skipped, and every removal (engine M2). */
public interface IntentCapabilitySyncRepository extends JpaRepository<IntentCapabilitySyncEntity, UUID> {

    /** The owner's last listing that was kept (a removal, by any of the removal triggers, and a late one don't count). */
    Optional<IntentCapabilitySyncEntity>
            findFirstByWsTenantNameAndProtocolAndOwnerNameAndAppliedTrueAndTriggerNotInOrderByAppliedAtDesc(
            String wsTenantName, String protocol, String ownerName, Collection<String> triggers);

    /** The owner's listings and removals, newest first. */
    List<IntentCapabilitySyncEntity> findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(
            String wsTenantName, String protocol, String ownerName, Pageable page);
}
