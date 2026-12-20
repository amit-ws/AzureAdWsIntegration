package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.ws.ThrowawayDatabaseTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The gateway's encryption keys on a real, freshly created database (build order step 55): the key table is created
 * with its one-active-key-per-tenant rule (or the gateway doesn't start); a tenant's first key is stored once when two
 * writers race; of two rotations from the same reading one is stored and the other refused, changing nothing; a value
 * sealed before a rotation still opens after it; and the table never holds a key in the clear.
 */
@ThrowawayDatabaseTest
class GatewayKeysDbTest {

    private static final String MADE_UP_ROOT = "local-made-up-for-GatewayKeysDbTest";

    @Autowired
    private JpaDataKeyStore store;

    @Autowired
    private KeyRing ring;

    @Autowired
    private SecretCryptoService crypto;

    @Autowired
    private JdbcTemplate jdbc;

    /**
     * The rows written here with a made-up wrapping are removed after each test: the database is shared by the run's
     * other contexts, and a gateway rightly refuses to start on keys its root key can't open.
     */
    @AfterEach
    void removeMadeUpKeys() {
        jdbc.update("delete from ws_agentic_security.gateway_data_key where root_key_id = ?", MADE_UP_ROOT);
    }

    private static String tenant() {
        return "keys-" + UUID.randomUUID();
    }

    private static DataKeyEntity row(String tenant, String id) {
        return DataKeyEntity.builder().id(id).wsTenantName(tenant).status(DataKeyEntity.ACTIVE).activeSlot(1)
                .wrapped("lw1:not-a-real-key").rootKeyId(MADE_UP_ROOT).checkMac("x".repeat(43))
                .createdAt(LocalDateTime.now().truncatedTo(ChronoUnit.MICROS)).createdBy("test").reason("test")
                .build();
    }

    private int active(String tenant) {
        Integer n = jdbc.queryForObject("select count(*) from ws_agentic_security.gateway_data_key "
                + "where ws_tenant_name = ? and active_slot = 1", Integer.class, tenant);
        return n == null ? 0 : n;
    }

    @Test
    @DisplayName("the key table is created with its one-active-key rule, and the gateway started on it")
    void createdWithItsRule() {
        assertThat(store.enforcesOneActive()).isTrue();
        Integer unique = jdbc.queryForObject("select count(*) from pg_constraint where conname = ? and contype = 'u'",
                Integer.class, DataKeyEntity.ONE_ACTIVE);
        assertThat(unique).isEqualTo(1);

        // without the rule the check says so (the gateway then refuses to start); the rule is put back at once
        jdbc.execute("alter table ws_agentic_security.gateway_data_key drop constraint " + DataKeyEntity.ONE_ACTIVE);
        try {
            assertThat(store.enforcesOneActive()).isFalse();
        } finally {
            jdbc.execute("alter table ws_agentic_security.gateway_data_key add constraint " + DataKeyEntity.ONE_ACTIVE
                    + " unique (ws_tenant_name, active_slot)");
        }
        assertThat(store.enforcesOneActive()).isTrue();
    }

    @Test
    @DisplayName("two first keys for one tenant at once: one is stored, the other is refused")
    void firstKeyRace() throws Exception {
        String tenant = tenant();
        CyclicBarrier start = new CyclicBarrier(2);
        List<CompletableFuture<String>> runs = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            String id = "dk-race-" + i + "-" + UUID.randomUUID().toString().substring(0, 8);
            runs.add(CompletableFuture.supplyAsync(() -> {
                try {
                    start.await(10, TimeUnit.SECONDS);
                    store.insertActive(row(tenant, id));
                    return "stored";
                } catch (DataKeyStore.ActiveKeyTakenException taken) {
                    return "refused";
                } catch (Exception e) {
                    return "failed: " + e;
                }
            }));
        }
        List<String> outcomes = new ArrayList<>();
        for (CompletableFuture<String> r : runs) {
            outcomes.add(r.get(30, TimeUnit.SECONDS));
        }
        assertThat(outcomes).containsExactlyInAnyOrder("stored", "refused");
        assertThat(active(tenant)).isEqualTo(1);
    }

    @Test
    @DisplayName("a rotation retires the current key and stores the next in one change; a second rotation from the "
            + "same reading is refused and changes nothing")
    void rotationFromAStaleReading() {
        String tenant = tenant();
        String first = ring.activeKeyId(tenant);
        KeyRing.Rotation r = ring.rotate(tenant, "admin-a", "first rotation");
        assertThat(r.retiredKeyId()).isEqualTo(first);
        assertThat(active(tenant)).isEqualTo(1);
        assertThat(store.byId(first)).get().satisfies(k -> {
            assertThat(k.getStatus()).isEqualTo(DataKeyEntity.RETIRED);
            assertThat(k.getActiveSlot()).isNull();
            assertThat(k.getRetiredBy()).isEqualTo("admin-a");
            assertThat(k.getRetiredAt()).isNotNull();
        });

        String late = "dk-late-" + UUID.randomUUID().toString().substring(0, 8);
        assertThatThrownBy(() -> store.rotate(tenant, first, row(tenant, late), LocalDateTime.now(), "admin-b"))
                .isInstanceOf(DataKeyStore.ActiveKeyTakenException.class);
        assertThat(store.byId(late)).isEmpty();
        assertThat(store.active(tenant)).get().extracting(DataKeyEntity::getId).isEqualTo(r.newKeyId());
    }

    @Test
    @DisplayName("what was sealed before a rotation still opens after it, and only for its tenant; the table holds "
            + "keys only wrapped")
    void sealedBeforeARotation() {
        String tenant = tenant();
        String before = crypto.encrypt(tenant, "a tool server key");
        ring.rotate(tenant, "admin", "rotation");
        String after = crypto.encrypt(tenant, "a tool server key");
        assertThat(SecretCryptoService.keyIdOf(after)).isNotEqualTo(SecretCryptoService.keyIdOf(before));
        assertThat(crypto.decryptIfEncrypted(tenant, before)).isEqualTo("a tool server key");
        assertThat(crypto.decryptIfEncrypted(tenant, after)).isEqualTo("a tool server key");
        assertThatThrownBy(() -> crypto.decryptIfEncrypted(tenant(), before))
                .isInstanceOf(KeyUnavailableException.class);

        List<String> wrapped = jdbc.queryForList("select wrapped from ws_agentic_security.gateway_data_key "
                + "where ws_tenant_name = ?", String.class, tenant);
        assertThat(wrapped).hasSize(2).allSatisfy(w -> assertThat(w).startsWith("lw1:"));
    }
}
