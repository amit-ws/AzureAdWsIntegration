package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Labels tried in preview (build order step 42). */
public interface IntentLabelPreviewRepository extends JpaRepository<IntentLabelPreviewEntity, UUID> {

    List<IntentLabelPreviewEntity> findByWsTenantNameAndStatus(String wsTenantName, String status);

    /** Every running preview of every tenant, for the sweep that ends the ones past their time or draft. */
    List<IntentLabelPreviewEntity> findByStatus(String status);

    long countByWsTenantNameAndStatus(String wsTenantName, String status);

    Optional<IntentLabelPreviewEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /** One preview, locked while it is ended, so two ends of it run one after the other. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select p from IntentLabelPreviewEntity p where p.id = :id and p.wsTenantName = :tenant")
    Optional<IntentLabelPreviewEntity> lockById(@Param("id") UUID id, @Param("tenant") String tenant);

    /** The running preview of a draft, if any. */
    Optional<IntentLabelPreviewEntity> findFirstByWsTenantNameAndDraftIdAndStatus(String wsTenantName, UUID draftId,
                                                                                 String status);

    /** The running preview of one tool or skill at one address, if any. */
    Optional<IntentLabelPreviewEntity>
            findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256AndStatus(
            String wsTenantName, String protocol, String ownerName, String kind, String upstreamKeyS256,
            String endpointS256, String status);

    /** A tenant's previews that ended after a time, newest first. */
    List<IntentLabelPreviewEntity> findByWsTenantNameAndStatusAndEndedAtAfterOrderByEndedAtDesc(String wsTenantName,
                                                                                              String status,
                                                                                              LocalDateTime after);
}
