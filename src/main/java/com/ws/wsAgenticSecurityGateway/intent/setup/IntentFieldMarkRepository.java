package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** The fields admins marked as written by the system, and the marks taken away (build order step 96). */
public interface IntentFieldMarkRepository extends JpaRepository<IntentFieldMarkEntity, UUID> {

    /** A tenant's marks in one state. */
    List<IntentFieldMarkEntity> findByWsTenantNameAndStatus(String wsTenantName, String status);

    /** The active mark on one field, held while it is changed. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from IntentFieldMarkEntity m where m.wsTenantName = :tenant and m.protocol = :protocol "
            + "and m.ownerName = :owner and m.toolKey = :tool and m.fieldPath = :path and m.status = 'ACTIVE'")
    Optional<IntentFieldMarkEntity> lockActive(@Param("tenant") String tenant, @Param("protocol") String protocol,
                                               @Param("owner") String owner, @Param("tool") String tool,
                                               @Param("path") String path);

    /** One mark, held while it is taken away. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from IntentFieldMarkEntity m where m.id = :id and m.wsTenantName = :tenant")
    Optional<IntentFieldMarkEntity> lockById(@Param("id") UUID id, @Param("tenant") String tenant);
}
