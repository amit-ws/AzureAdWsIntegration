package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Each tenant's drafted labels (build order step 36). */
public interface IntentLabelDraftRepository extends JpaRepository<IntentLabelDraftEntity, UUID> {

    List<IntentLabelDraftEntity> findByWsTenantNameAndStatus(String wsTenantName, String status);

    List<IntentLabelDraftEntity> findByWsTenantNameAndStatusAndProtocolAndOwnerName(String wsTenantName, String status,
                                                                                   String protocol, String ownerName);

    Optional<IntentLabelDraftEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /**
     * One draft, locked for a review (build order step 37): two reviews of the same draft run one after the other, and
     * the second sees what the first did.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select d from IntentLabelDraftEntity d where d.id = :id and d.wsTenantName = :tenant")
    Optional<IntentLabelDraftEntity> lockForReview(@Param("id") UUID id, @Param("tenant") String tenant);

    /** A tenant's drafts closed for one reason, such as the rejected ones (build order step 37). */
    List<IntentLabelDraftEntity> findByWsTenantNameAndStatusAndClosedWhy(String wsTenantName, String status,
                                                                        String closedWhy);

    /** One server's or agent's drafts closed for one reason. */
    List<IntentLabelDraftEntity> findByWsTenantNameAndStatusAndClosedWhyAndProtocolAndOwnerName(
            String wsTenantName, String status, String closedWhy, String protocol, String ownerName);

    /** The open draft of one tool or skill at one address, if any. */
    Optional<IntentLabelDraftEntity>
            findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256AndStatus(
            String wsTenantName, String protocol, String ownerName, String kind, String upstreamKeyS256,
            String endpointS256, String status);

    /** Whether the key allowing one open draft per tool per address exists as it must (1 when the table is right). */
    @Query(value = "select count(*) from pg_constraint where conname = 'uk_intent_label_draft_open' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_label_draft') "
            + "and pg_get_constraintdef(oid) like '%open_slot%'", nativeQuery = true)
    long countDraftKeys();
}
