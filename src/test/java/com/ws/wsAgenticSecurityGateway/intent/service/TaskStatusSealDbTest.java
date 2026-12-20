package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 57 against a real database: a request's status is sealed when the gateway stops it, with the stop
 * itself (one update, only from open); requests made before statuses were sealed are sealed once, at the first start
 * after the upgrade, and a seal taken away later is never put back by a start.
 */
@ThrowawayDatabaseTest
class TaskStatusSealDbTest {

    @Autowired
    private IntentTaskRepository tasks;

    @Autowired
    private TaskStore store;

    @Autowired
    private SecretCryptoService crypto;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactions;

    private final String tenant = "test-task-seal-" + UUID.randomUUID();

    private UUID request(boolean sealed) {
        UUID id = UUID.randomUUID();
        String keyId = crypto.activeKeyId(tenant);
        String s256 = CanonicalJson.s256("task-" + id);
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        tasks.saveAndFlush(IntentTaskEntity.builder()
                .id(id).wsTenantName(tenant).ownerSub("sub-1").ownerIdp("https://idp.example/realms/r")
                .frontDoorAzp("console").turnId("turn-" + id).wordsEnc("x").keyId(keyId).wordsS256(s256)
                .taskJson("{}").taskS256(s256).createdAt(now).expiresAt(now.plusHours(1)).status("ACTIVE")
                .statusKeyId(sealed ? keyId : null)
                .statusSeal(sealed ? TaskStatusSeal.seal(crypto, keyId, id, s256, "ACTIVE", null, null) : null)
                .build());
        return id;
    }

    private IntentTaskEntity row(UUID id) {
        return tasks.findById(id).orElseThrow();
    }

    @Test
    @DisplayName("a stop seals the stopped status with it, once: a second stop changes nothing")
    void stopSealed() {
        UUID id = request(true);
        assertThat(store.stop(id, TaskStore.STOP_PERSON, Instant.now())).isTrue();
        IntentTaskEntity stopped = row(id);
        assertThat(stopped.getStatus()).isEqualTo(TaskStore.STOPPED);
        assertThat(stopped.getStatusReason()).isEqualTo(TaskStore.STOP_PERSON);
        assertThat(TaskStatusSeal.matches(crypto, stopped)).isTrue();
        assertThat(store.stop(id, TaskStore.STOP_ADMIN, Instant.now())).isFalse();
        assertThat(row(id).getStatusReason()).isEqualTo(TaskStore.STOP_PERSON);
        assertThat(store.stop(UUID.randomUUID(), TaskStore.STOP_PERSON, Instant.now())).isFalse();
    }

    @Test
    @DisplayName("at the first start after the upgrade, requests with no seal are sealed as they are; once any request "
            + "has a seal, a start seals nothing (a seal taken away later stays away and the request is refused)")
    void oldRequestsSealedOnce() {
        UUID old = request(false);
        UUID older = request(false);
        TaskSealsAtStart firstStart = new TaskSealsAtStart(noneSealedYet(), crypto, jdbc, transactions);
        assertThat(firstStart.sealOldRequests()).isGreaterThanOrEqualTo(2);
        assertThat(TaskStatusSeal.matches(crypto, row(old))).isTrue();
        assertThat(TaskStatusSeal.matches(crypto, row(older))).isTrue();

        jdbc.update("update ws_agentic_security.intent_task set status_seal = null where id = ?", old);
        assertThat(new TaskSealsAtStart(tasks, crypto, jdbc, transactions).sealOldRequests()).isZero();
        assertThat(row(old).getStatusSeal()).isNull();
        assertThat(TaskStatusSeal.matches(crypto, row(old))).isFalse();
    }

    /** The real repository, answering as on a database where no request has a seal yet. */
    private IntentTaskRepository noneSealedYet() {
        return (IntentTaskRepository) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{IntentTaskRepository.class}, (proxy, method, args) -> {
                    if ("existsByStatusSealIsNotNull".equals(method.getName())) {
                        return false;
                    }
                    try {
                        return method.invoke(tasks, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }
}
