package com.ws.wsAgenticSecurityGateway.common.crypto;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/** The data keys in the gateway's database; every change commits in its own transaction. */
@Component
public class JpaDataKeyStore implements DataKeyStore {

    private final DataKeyRepository repository;
    private final TransactionTemplate own;

    public JpaDataKeyStore(DataKeyRepository repository, PlatformTransactionManager transactions) {
        this.repository = repository;
        this.own = new TransactionTemplate(transactions);
        this.own.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Override
    public List<DataKeyEntity> all() {
        return repository.findAll();
    }

    @Override
    public Optional<DataKeyEntity> byId(String id) {
        return id == null ? Optional.empty() : repository.findById(id);
    }

    @Override
    public Optional<DataKeyEntity> active(String tenant) {
        return repository.findByWsTenantNameAndActiveSlot(tenant, 1);
    }

    @Override
    public List<DataKeyEntity> ofTenant(String tenant) {
        return repository.findByWsTenantNameOrderByCreatedAtDesc(tenant);
    }

    @Override
    public void insertActive(DataKeyEntity key) {
        try {
            own.executeWithoutResult(s -> repository.saveAndFlush(key));
        } catch (DataIntegrityViolationException e) {
            throw new ActiveKeyTakenException("The tenant already has an active key");
        }
    }

    @Override
    public void rotate(String tenant, String currentId, DataKeyEntity next, LocalDateTime at, String by) {
        try {
            own.executeWithoutResult(s -> {
                if (repository.retire(currentId, tenant, at, by) != 1) {
                    throw new ActiveKeyTakenException("The key was rotated by someone else first");
                }
                repository.saveAndFlush(next);
            });
        } catch (DataIntegrityViolationException e) {
            throw new ActiveKeyTakenException("The key was rotated by someone else first");
        }
    }

    @Override
    public void rewrap(String id, String wrapped, String rootKeyId, LocalDateTime at) {
        own.executeWithoutResult(s -> repository.findById(id).ifPresent(key -> {
            key.setWrapped(wrapped);
            key.setRootKeyId(rootKeyId);
            key.setRewrappedAt(at);
            repository.saveAndFlush(key);
        }));
    }

    @Override
    public boolean enforcesOneActive() {
        return repository.countActiveConstraint() == 1;
    }
}
