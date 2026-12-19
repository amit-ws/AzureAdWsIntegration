package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.LockModeType;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Setup changes waiting for a second admin, and the ones decided (build order step 38). Always within a tenant. */
public interface IntentPendingChangeRepository extends JpaRepository<IntentPendingChangeEntity, UUID> {

    Optional<IntentPendingChangeEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /** The change held for deciding: a second decision on the same change waits for the first and then sees it. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from IntentPendingChangeEntity c where c.id = :id and c.wsTenantName = :tenant")
    Optional<IntentPendingChangeEntity> lockForDecision(@Param("id") UUID id, @Param("tenant") String tenant);

    /** The change waiting on one subject (a label draft), if any: at most one by the unique key. */
    Optional<IntentPendingChangeEntity> findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(String wsTenantName,
                                                                                         String kind, UUID subjectId,
                                                                                         String status);

    /** The changes waiting on these subjects, as the draft list shows them. */
    List<IntentPendingChangeEntity> findByWsTenantNameAndKindAndStatusAndSubjectIdIn(String wsTenantName, String kind,
                                                                                   String status,
                                                                                   List<UUID> subjectIds);

    /** A tenant's changes in one state, newest first. */
    List<IntentPendingChangeEntity> findByWsTenantNameAndStatusOrderByRequestedAtDesc(String wsTenantName,
                                                                                    String status, Pageable page);

    /** A tenant's changes in any state, newest first. */
    List<IntentPendingChangeEntity> findByWsTenantNameOrderByRequestedAtDesc(String wsTenantName, Pageable page);
}
