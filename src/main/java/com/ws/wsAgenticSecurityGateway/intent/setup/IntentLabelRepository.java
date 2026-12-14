package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.Lock;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Each tenant's labels (engine M3). */
public interface IntentLabelRepository extends JpaRepository<IntentLabelEntity, UUID> {

    List<IntentLabelEntity> findByWsTenantName(String wsTenantName);

    List<IntentLabelEntity> findByWsTenantNameAndStatusIn(String wsTenantName, Collection<String> statuses);

    Optional<IntentLabelEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /** The label of one tool or skill at one address, if any: there is one at most (uk_intent_label_key). */
    Optional<IntentLabelEntity> findFirstByWsTenantNameAndProtocolAndOwnerNameAndKindAndUpstreamKeyS256AndEndpointS256(
            String wsTenantName, String protocol, String ownerName, String kind, String upstreamKeyS256,
            String endpointS256);

    /**
     * The label, locked until the transaction ends: two changes to one label run one after the other, so the second
     * reads what the first wrote (and its history entry gets the next number) instead of failing halfway.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select l from IntentLabelEntity l where l.id = :id and l.wsTenantName = :tenant")
    Optional<IntentLabelEntity> lockForChange(@Param("id") UUID id, @Param("tenant") String tenant);

    /**
     * How many of the two unique keys the labels rely on exist as they must (2 when the tables were created correctly):
     * the label's key counts only when it includes the address (build order step 35).
     */
    @Query(value = "select (select count(*) from pg_constraint where conname = 'uk_intent_label_key' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_label') "
            + "and pg_get_constraintdef(oid) like '%endpoint_s256%') "
            + "+ (select count(*) from pg_constraint where conname = 'uk_intent_review_event_seq' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_review_event'))", nativeQuery = true)
    long countLabelKeys();
}
