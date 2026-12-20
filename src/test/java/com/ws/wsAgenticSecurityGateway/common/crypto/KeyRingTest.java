package com.ws.wsAgenticSecurityGateway.common.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The gateway's data keys: made, wrapped, checked at start, rotated, and moved to a new root (build order step 55). */
class KeyRingTest {

    private final MemoryDataKeyStore store = new MemoryDataKeyStore();

    private KeyRing ring(RootKey root, RootKey previous) {
        return new KeyRing(store, root, previous, null, Duration.ofSeconds(30), Clock.systemUTC());
    }

    @Test
    @DisplayName("a tenant's first key is made when first needed, stored only wrapped, and reused")
    void firstKey() {
        KeyRing ring = ring(TestCrypto.root(), null);
        assertThat(store.size()).isZero();
        String id = ring.activeKeyId("acme");
        assertThat(id).matches("dk-\\d{8}-[0-9A-HJKMNP-TV-Z]{8}");
        assertThat(ring.activeKeyId("acme")).isEqualTo(id);

        DataKeyEntity row = store.raw(id);
        assertThat(row.getStatus()).isEqualTo(DataKeyEntity.ACTIVE);
        assertThat(row.getActiveSlot()).isEqualTo(1);
        assertThat(row.getRootKeyId()).isEqualTo(TestCrypto.root().id());
        assertThat(row.getWrapped()).startsWith("lw1:")
                .doesNotContain(Base64.getEncoder().withoutPadding().encodeToString(ring.material(id)));
        assertThat(row.getCheckMac()).hasSize(43);
        assertThat(ring.tenantOf(id)).isEqualTo("acme");
        assertThat(ring.activeKeyId("globex")).isNotEqualTo(id);
        assertThatThrownBy(() -> ring.activeKeyId(" ")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("a restart opens every stored key with the same root key")
    void restart() {
        KeyRing first = ring(TestCrypto.root(), null);
        String a = first.activeKeyId("acme");
        byte[] material = first.material(a);
        String b = first.rotate("acme", "admin", "test").newKeyId();

        KeyRing again = ring(TestCrypto.root(), null);
        assertThat(again.material(a)).isEqualTo(material);
        assertThat(again.activeKeyId("acme")).isEqualTo(b);
        assertThat(again.rewrappedAtStart()).isZero();
    }

    @Test
    @DisplayName("a rotation makes a new active key and retires the old one, which still opens")
    void rotate() {
        KeyRing ring = ring(TestCrypto.root(), null);
        String a = ring.activeKeyId("acme");
        KeyRing.Rotation r = ring.rotate("acme", "alice", "  quarterly rotation  ");
        assertThat(r.retiredKeyId()).isEqualTo(a);
        assertThat(r.newKeyId()).isNotEqualTo(a);
        assertThat(ring.activeKeyId("acme")).isEqualTo(r.newKeyId());

        DataKeyEntity old = store.raw(a);
        assertThat(old.getStatus()).isEqualTo(DataKeyEntity.RETIRED);
        assertThat(old.getActiveSlot()).isNull();
        assertThat(old.getRetiredBy()).isEqualTo("alice");
        assertThat(old.getRetiredAt()).isNotNull();
        assertThat(store.raw(r.newKeyId()).getReason()).isEqualTo("quarterly rotation");
        assertThat(ring.material(a)).hasSize(32);

        List<KeyRing.KeyView> views = ring.keysOf("acme");
        assertThat(views).extracting(KeyRing.KeyView::id).containsExactlyInAnyOrder(a, r.newKeyId());
        assertThat(views.toString()).doesNotContain(store.raw(a).getWrapped());

        KeyRing.Rotation first = ring(TestCrypto.root(), null).rotate("fresh-tenant", "bob", "first");
        assertThat(first.retiredKeyId()).as("a tenant with no key gets its first").isNull();
    }

    @Test
    @DisplayName("two rotations at once: one wins, the other is refused and changes nothing")
    void rotationRace() {
        KeyRing ring = ring(TestCrypto.root(), null);
        String a = ring.activeKeyId("acme");
        KeyRing other = ring(TestCrypto.root(), null);
        String won = other.rotate("acme", "bob", "first").newKeyId();

        MemoryDataKeyStore racing = new MemoryDataKeyStore() {
            @Override
            public synchronized java.util.Optional<DataKeyEntity> active(String tenant) {
                return store.byId(a); // what the loser read before the winner finished
            }

            @Override
            public synchronized void rotate(String tenant, String currentId, DataKeyEntity next,
                                            java.time.LocalDateTime at, String by) {
                store.rotate(tenant, currentId, next, at, by);
            }

            @Override
            public synchronized java.util.Optional<DataKeyEntity> byId(String id) {
                return store.byId(id);
            }

            @Override
            public synchronized List<DataKeyEntity> all() {
                return store.all();
            }
        };
        KeyRing loser = new KeyRing(racing, TestCrypto.root(), null, null, Duration.ofSeconds(30), Clock.systemUTC());
        assertThatThrownBy(() -> loser.rotate("acme", "carol", "second"))
                .isInstanceOf(DataKeyStore.ActiveKeyTakenException.class);
        assertThat(store.active("acme")).get().extracting(DataKeyEntity::getId).isEqualTo(won);
        assertThat(store.ofTenant("acme")).hasSize(2);
    }

    @Test
    @DisplayName("two gateways making a tenant's first key at once end with one key")
    void firstKeyRace() {
        KeyRing winner = ring(TestCrypto.root(), null);
        String won = winner.activeKeyId("acme");
        MemoryDataKeyStore late = new MemoryDataKeyStore() {
            private boolean first = true;

            @Override
            public synchronized java.util.Optional<DataKeyEntity> active(String tenant) {
                if (first) {
                    first = false;
                    return java.util.Optional.empty(); // read before the winner stored its key
                }
                return store.active(tenant);
            }

            @Override
            public synchronized void insertActive(DataKeyEntity key) {
                store.insertActive(key);
            }

            @Override
            public synchronized java.util.Optional<DataKeyEntity> byId(String id) {
                return store.byId(id);
            }
        };
        KeyRing loser = new KeyRing(late, TestCrypto.root(), null, null, Duration.ofSeconds(30), Clock.systemUTC());
        assertThat(loser.activeKeyId("acme")).isEqualTo(won);
        assertThat(store.ofTenant("acme")).hasSize(1);
    }

    @Test
    @DisplayName("another gateway's rotation is seen once the active key id is read again")
    void activeCache() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-20T10:00:00Z"));
        Clock clock = new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };
        KeyRing mine = new KeyRing(store, TestCrypto.root(), null, null, Duration.ofSeconds(30), clock);
        String a = mine.activeKeyId("acme");
        String b = ring(TestCrypto.root(), null).rotate("acme", "admin", "elsewhere").newKeyId();
        assertThat(mine.activeKeyId("acme")).as("still within the cache time").isEqualTo(a);
        now.set(now.get().plusSeconds(31));
        assertThat(mine.activeKeyId("acme")).isEqualTo(b);
        assertThat(mine.material(b)).as("a key another gateway made is opened when first needed").hasSize(32);
    }

    @Test
    @DisplayName("a start refuses keys wrapped by a root it doesn't have, naming the setting that fixes it")
    void unknownRoot() {
        ring(TestCrypto.root(1), null).activeKeyId("acme");
        assertThatThrownBy(() -> ring(TestCrypto.root(2), null))
                .isInstanceOf(KeySetupException.class)
                .hasMessageContaining("isn't configured")
                .satisfies(e -> assertThat(((KeySetupException) e).action()).contains("ws.gateway.keys.previous-root"));
    }

    @Test
    @DisplayName("a new root: with the previous one set, stored keys are wrapped again by the new one at start")
    void moveToNewRoot() {
        KeyRing before = ring(TestCrypto.root(1), null);
        String a = before.activeKeyId("acme");
        String b = before.activeKeyId("globex");
        byte[] material = before.material(a);

        KeyRing moving = ring(TestCrypto.root(2), TestCrypto.root(1));
        assertThat(moving.rewrappedAtStart()).isEqualTo(2);
        assertThat(store.raw(a).getRootKeyId()).isEqualTo(TestCrypto.root(2).id());
        assertThat(store.raw(a).getRewrappedAt()).isNotNull();
        assertThat(moving.material(a)).isEqualTo(material);
        assertThat(moving.previousRoot()).isNotNull();

        KeyRing after = ring(TestCrypto.root(2), null);
        assertThat(after.material(a)).isEqualTo(material);
        assertThat(after.material(b)).hasSize(32);
        assertThat(after.rewrappedAtStart()).isZero();
    }

    @Test
    @DisplayName("a stored key that was changed, or moved to another id or tenant, stops the start")
    void changedKeysStopTheStart() {
        KeyRing ring = ring(TestCrypto.root(), null);
        String a = ring.activeKeyId("acme");
        String b = ring.activeKeyId("globex");

        DataKeyEntity row = store.raw(a);
        String wrapped = row.getWrapped();
        String check = row.getCheckMac();

        row.setCheckMac(store.raw(b).getCheckMac());
        assertThatThrownBy(() -> ring(TestCrypto.root(), null)).isInstanceOf(KeySetupException.class)
                .hasMessageContaining(a);
        row.setCheckMac(check);

        row.setWsTenantName("globex-2");
        assertThatThrownBy(() -> ring(TestCrypto.root(), null)).isInstanceOf(KeySetupException.class);
        row.setWsTenantName("acme");

        byte[] bytes = Base64.getDecoder().decode(wrapped.substring(4));
        bytes[bytes.length - 1] ^= 1;
        row.setWrapped("lw1:" + Base64.getEncoder().encodeToString(bytes));
        assertThatThrownBy(() -> ring(TestCrypto.root(), null)).isInstanceOf(KeySetupException.class);
        row.setWrapped(wrapped);

        assertThat(ring(TestCrypto.root(), null).material(a)).hasSize(32);
    }

    @Test
    @DisplayName("without the one-active-key rule in the store the gateway doesn't start")
    void oneActiveRule() {
        store.dropOneActiveRule();
        assertThatThrownBy(() -> ring(TestCrypto.root(), null)).isInstanceOf(KeySetupException.class)
                .hasMessageContaining(DataKeyEntity.ONE_ACTIVE);
    }

    @Test
    @DisplayName("a key the gateway doesn't have, and the old key without its setting, are refused plainly")
    void unavailable() {
        KeyRing ring = ring(TestCrypto.root(), null);
        assertThatThrownBy(() -> ring.material("dk-20261220-ZZZZZZZZ")).isInstanceOf(KeyUnavailableException.class);
        assertThatThrownBy(() -> ring.purposeKey(null, "p")).isInstanceOf(KeyUnavailableException.class);
        assertThat(ring.hasOldKey()).isFalse();
        assertThat(ring.root().kind()).isEqualTo("FILE");
        assertThat(ring.root().id()).startsWith("local-");
        assertThat(ring.previousRoot()).isNull();
    }
}
