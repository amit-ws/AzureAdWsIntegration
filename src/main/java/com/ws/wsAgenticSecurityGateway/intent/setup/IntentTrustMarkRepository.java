package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** The marks admins set on agents and servers, and the ones taken away (build order step 39). Always within a tenant. */
public interface IntentTrustMarkRepository extends JpaRepository<IntentTrustMarkEntity, UUID> {

    /** A tenant's marks in one state. */
    List<IntentTrustMarkEntity> findByWsTenantNameAndStatus(String wsTenantName, String status);

    /** A tenant's marks in every state, newest first. */
    List<IntentTrustMarkEntity> findByWsTenantNameOrderBySetAtDesc(String wsTenantName);

    /** Every mark of one kind ever set on one agent or server, newest first. */
    List<IntentTrustMarkEntity> findByWsTenantNameAndKindAndProtocolAndOwnerNameOrderBySetAtDesc(String wsTenantName,
                                                                                               String kind,
                                                                                               String protocol,
                                                                                               String ownerName);

    /** The active mark of one kind on one agent or server, held while it is changed. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from IntentTrustMarkEntity m where m.wsTenantName = :tenant and m.kind = :kind "
            + "and m.protocol = :protocol and m.ownerName = :owner and m.status = 'ACTIVE'")
    Optional<IntentTrustMarkEntity> lockActive(@Param("tenant") String tenant, @Param("kind") String kind,
                                               @Param("protocol") String protocol, @Param("owner") String owner);

    /** One mark, held while it is taken away. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from IntentTrustMarkEntity m where m.id = :id and m.wsTenantName = :tenant")
    Optional<IntentTrustMarkEntity> lockById(@Param("id") UUID id, @Param("tenant") String tenant);
}
