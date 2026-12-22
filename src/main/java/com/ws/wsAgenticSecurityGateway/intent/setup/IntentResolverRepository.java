package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

/** The directory tools admins set the gateway to find recipients with (build order step 98). */
public interface IntentResolverRepository extends JpaRepository<IntentResolverEntity, UUID> {

    /** A tenant's resolvers in force, oldest first: the order they are tried in. */
    List<IntentResolverEntity> findByWsTenantNameAndRemovedAtIsNullOrderByCreatedAtAsc(String wsTenantName);
}
