package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Each tenant's drafted labels (build order step 36). */
public interface IntentLabelDraftRepository extends JpaRepository<IntentLabelDraftEntity, UUID> {

    List<IntentLabelDraftEntity> findByWsTenantNameAndStatus(String wsTenantName, String status);

    List<IntentLabelDraftEntity> findByWsTenantNameAndStatusAndProtocolAndOwnerName(String wsTenantName, String status,
                                                                                   String protocol, String ownerName);

    Optional<IntentLabelDraftEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /** Whether the key allowing one open draft per tool per address exists as it must (1 when the table is right). */
    @Query(value = "select count(*) from pg_constraint where conname = 'uk_intent_label_draft_open' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_label_draft') "
            + "and pg_get_constraintdef(oid) like '%open_slot%'", nativeQuery = true)
    long countDraftKeys();
}
