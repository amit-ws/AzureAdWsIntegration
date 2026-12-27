package com.ws.azureAdIntegration;

import jakarta.persistence.EntityManagerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Stands in for one of the older modules' controllers in tests: it lives in their package and says whether its request
 * keeps a database session. Not a component, so only a test that registers it can reach it.
 */
public class OlderModuleProbe {

    private final EntityManagerFactory entityManagers;

    public OlderModuleProbe(EntityManagerFactory entityManagers) {
        this.entityManagers = entityManagers;
    }

    public ResponseEntity<String> keepsItsSession() {
        return ResponseEntity.ok(String.valueOf(TransactionSynchronizationManager.hasResource(entityManagers)));
    }
}
