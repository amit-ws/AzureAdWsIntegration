package com.ws.wsAgenticSecurityGateway.intent.binding;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

/** The values requests' reads brought back (build order step 97). */
public interface IntentBindingRepository extends JpaRepository<IntentBindingEntity, UUID> {

    /** One request's chain, in order. */
    List<IntentBindingEntity> findByWsTenantNameAndTaskIdOrderBySeqAsc(String wsTenantName, UUID taskId);
}
