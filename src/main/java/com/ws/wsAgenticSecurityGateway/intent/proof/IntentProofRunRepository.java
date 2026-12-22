package com.ws.wsAgenticSecurityGateway.intent.proof;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Build order step 108: a tenant's proof runs. */
public interface IntentProofRunRepository extends JpaRepository<IntentProofRunEntity, UUID> {

    List<IntentProofRunEntity> findTop50ByWsTenantNameOrderByCreatedAtDesc(String wsTenantName);

    Optional<IntentProofRunEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);
}
