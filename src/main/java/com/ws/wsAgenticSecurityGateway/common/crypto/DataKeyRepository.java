package com.ws.wsAgenticSecurityGateway.common.crypto;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface DataKeyRepository extends JpaRepository<DataKeyEntity, String> {

    Optional<DataKeyEntity> findByWsTenantNameAndActiveSlot(String tenant, Integer activeSlot);

    List<DataKeyEntity> findByWsTenantNameOrderByCreatedAtDesc(String tenant);

    /** Retires the tenant's ACTIVE key if it's still {@code id}; 0 when another rotation got there first. */
    @Modifying
    @Query("UPDATE DataKeyEntity k SET k.status = 'RETIRED', k.activeSlot = null, k.retiredAt = :at, "
            + "k.retiredBy = :by WHERE k.id = :id AND k.wsTenantName = :tenant AND k.activeSlot = 1")
    int retire(@Param("id") String id, @Param("tenant") String tenant, @Param("at") LocalDateTime at,
               @Param("by") String by);

    /** Whether the one-active-key-per-tenant unique key exists (1 when the table was created correctly). */
    @Query(value = "select count(*) from pg_constraint where conname = 'uk_gateway_data_key_active' "
            + "and conrelid = to_regclass('ws_agentic_security.gateway_data_key')", nativeQuery = true)
    long countActiveConstraint();
}
