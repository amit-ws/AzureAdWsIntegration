package com.ws.wsAgenticSecurityGateway.audit.evidence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/** A tenant's report-signing keys (build order step 57). */
public interface EvidenceKeyRepository extends JpaRepository<EvidenceKeyEntity, String> {

    Optional<EvidenceKeyEntity> findFirstByWsTenantNameAndStatus(String wsTenantName, String status);

    Optional<EvidenceKeyEntity> findByIdAndWsTenantName(String id, String wsTenantName);

    List<EvidenceKeyEntity> findByWsTenantNameOrderByCreatedAtDesc(String wsTenantName);

    /** Retires the tenant's active key and erases its private part. Returns 1 if it was still the active one. */
    @Modifying
    @Query("UPDATE EvidenceKeyEntity k SET k.status = 'RETIRED', k.activeSlot = null, k.privateSealed = null, "
            + "k.retiredAt = :at, k.retiredBy = :by WHERE k.id = :id AND k.wsTenantName = :tenant "
            + "AND k.status = 'ACTIVE'")
    int retire(@Param("id") String id, @Param("tenant") String tenant, @Param("at") LocalDateTime at,
               @Param("by") String by);
}
