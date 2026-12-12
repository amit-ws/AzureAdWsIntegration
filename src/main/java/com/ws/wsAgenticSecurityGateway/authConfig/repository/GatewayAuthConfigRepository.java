package com.ws.wsAgenticSecurityGateway.authConfig.repository;

import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface GatewayAuthConfigRepository extends JpaRepository<GatewayAuthConfigEntity, UUID> {

    Optional<GatewayAuthConfigEntity> findFirstByOrderByCreatedAtAsc();

    Optional<GatewayAuthConfigEntity> findFirstByEnabledTrueOrderByCreatedAtAsc();

    boolean existsByIdNot(UUID id);

    Optional<GatewayAuthConfigEntity> findFirstByWsTenantNameOrderByCreatedAtAsc(String wsTenantName);

    Optional<GatewayAuthConfigEntity> findFirstByEnabledTrueAndWsTenantNameOrderByCreatedAtAsc(String wsTenantName);

    boolean existsByIdNotAndWsTenantName(UUID id, String wsTenantName);

    Optional<GatewayAuthConfigEntity> findFirstByIssuerUri(String issuerUri);

    /** The enabled sign-in rows in one sign-in mode: what links each issuer to its tenant (see IssuerTenants). */
    List<GatewayAuthConfigEntity> findByEnabledTrueAndAuthMode(String authMode);

    /**
     * Whether any tenant has an enabled sign-in in this mode: read fresh by the admin chain's first-sign-in setup
     * exception, which only holds while no tenant has a working sign-in.
     */
    boolean existsByEnabledTrueAndAuthMode(String authMode);
}
