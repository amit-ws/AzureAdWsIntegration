package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** The time targets of the tenant's review queues (build order step 42). */
public interface IntentReviewTargetRepository extends JpaRepository<IntentReviewTargetEntity, UUID> {

    List<IntentReviewTargetEntity> findByWsTenantName(String wsTenantName);

    Optional<IntentReviewTargetEntity> findFirstByWsTenantNameAndProtocolAndOwnerName(String wsTenantName,
                                                                                      String protocol,
                                                                                      String ownerName);
}
