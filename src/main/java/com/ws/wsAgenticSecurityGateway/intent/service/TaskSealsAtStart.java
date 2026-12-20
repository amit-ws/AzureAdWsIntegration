package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/**
 * Seals, once, the status of the requests made before request statuses were sealed (engine plan, build order step
 * 57). It runs when the gateway starts, before it takes any call, and only while no request has a seal yet: from then
 * on every request is sealed when it is made, and a request found with no seal had it taken away, so it is refused at
 * its next use. All or nothing: if any can't be sealed, none is, and the next start tries again.
 */
@Slf4j
@Component
public class TaskSealsAtStart implements SmartInitializingSingleton {

    /** One request's status, as stored. */
    record Unsealed(UUID id, String tenant, String taskS256, String status, String reason, LocalDateTime changedAt) {
    }

    private final IntentTaskRepository repository;
    private final SecretCryptoService crypto;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transactions;

    public TaskSealsAtStart(IntentTaskRepository repository, SecretCryptoService crypto, JdbcTemplate jdbc,
                            PlatformTransactionManager transactionManager) {
        this.repository = repository;
        this.crypto = crypto;
        this.jdbc = jdbc;
        this.transactions = new TransactionTemplate(transactionManager);
    }

    @Override
    public void afterSingletonsInstantiated() {
        try {
            int sealed = sealOldRequests();
            if (sealed > 0) {
                log.info("Sealed the status of {} request(s) made before request statuses were sealed", sealed);
            }
        } catch (RuntimeException e) {
            log.error("Couldn't seal the status of the requests made before request statuses were sealed ({}); "
                    + "they are refused at their next use until a start seals them", e.getClass().getSimpleName());
        }
    }

    /** Seals every request with no seal, when none has one yet. Returns how many were sealed. */
    int sealOldRequests() {
        if (repository.existsByStatusSealIsNotNull()) {
            return 0;
        }
        List<Unsealed> rows = jdbc.query("select id, ws_tenant_name, task_s256, status, status_reason, "
                        + "status_changed_at from ws_agentic_security.intent_task where status_seal is null",
                (rs, n) -> new Unsealed(rs.getObject("id", UUID.class), rs.getString("ws_tenant_name"),
                        rs.getString("task_s256"), rs.getString("status"), rs.getString("status_reason"),
                        rs.getObject("status_changed_at", LocalDateTime.class)));
        if (rows.isEmpty()) {
            return 0;
        }
        Integer sealed = transactions.execute(status -> {
            int n = 0;
            for (Unsealed r : rows) {
                String keyId = crypto.activeKeyId(r.tenant());
                n += repository.sealStatus(r.id(), TaskStatusSeal.seal(crypto, keyId, r.id(), r.taskS256(),
                        r.status(), r.reason(), r.changedAt()), keyId);
            }
            return n;
        });
        return sealed == null ? 0 : sealed;
    }
}
