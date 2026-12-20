package com.ws.wsAgenticSecurityGateway.common.crypto;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The gateway's keys (engine plan, build order step 55): per-tenant data keys, made by the gateway and stored only
 * wrapped by the customer's root key. A tenant's ACTIVE key encrypts and seals everything new; a rotation makes a
 * new ACTIVE key and RETIRES the old one, which still opens and checks what it sealed. Every encrypted value and seal
 * names its key, so older ones keep working after any number of rotations.
 *
 * <p>At start the root key must open every stored key (each key's own check binds it to its id and tenant). Keys a
 * previous root wrapped are wrapped again by the current one; a key wrapped by a root that isn't configured stops the
 * start, as does a root that doesn't open its keys: the gateway never starts with a key it can't use or sealing new
 * things under a root while older ones can't be read.
 *
 * <p>The old key setting ({@code ws.gateway.server-config-encryption.key}) only opens and checks what was sealed
 * before keys had ids; nothing new is sealed with it. There is no key in the code.
 */
@Slf4j
@Component
public class KeyRing {

    /** What names a value or a seal made before keys had ids. */
    public static final String OLD_KEY = "old";

    static final String CHECK_PURPOSE = "ws-gateway-data-key-check/v1";
    static final String WRAP_CONTEXT = "ws-gateway-data-key/v1";
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);
    private static final char[] BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray();

    private final DataKeyStore store;
    private final RootKey root;
    private final RootKey previous;
    private final byte[] oldKey;
    private final Duration activeTtl;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, DataKey> keys = new ConcurrentHashMap<>();
    private final Map<String, Active> active = new ConcurrentHashMap<>();
    private final Map<String, byte[]> derived = new ConcurrentHashMap<>();
    private final int rewrapped;

    @Autowired
    public KeyRing(KeyProperties properties, DataKeyStore store, RootKeys roots,
                   @Value("${ws.gateway.server-config-encryption.key:}") String oldSetting) {
        this(store, roots.root(properties), roots.previous(properties), oldSetting, properties.getActiveCacheTtl(),
                Clock.systemUTC());
    }

    KeyRing(DataKeyStore store, RootKey root, RootKey previous, String oldSetting, Duration activeTtl, Clock clock) {
        this.store = store;
        this.root = root;
        this.previous = previous;
        this.oldKey = oldSetting == null || oldSetting.isBlank() ? null : sha256(oldSetting);
        this.activeTtl = activeTtl == null ? Duration.ofSeconds(30) : activeTtl;
        this.clock = clock;
        if (!store.enforcesOneActive()) {
            throw new KeySetupException("The gateway's key table is missing its one-active-key-per-tenant rule ("
                    + DataKeyEntity.ONE_ACTIVE + "), so two keys could both be in use.",
                    "Let the gateway create the table on a fresh start, or add that unique key on (ws_tenant_name, "
                            + "active_slot).");
        }
        this.rewrapped = openStoredKeys();
        log.info("Gateway keys: root key {} ({}{}), {} stored key(s) open{}{}", root.id(), root.kind(),
                root.development() ? ", development" : "", keys.size(),
                rewrapped > 0 ? ", " + rewrapped + " wrapped again by it" : "",
                oldKey != null ? "; the old key setting opens only what was sealed before keys had ids" : "");
    }

    // ── Start ───────────────────────────────────────────────────────────────────────────────────────────────

    private int openStoredKeys() {
        Map<String, List<DataKeyEntity>> byRoot = new LinkedHashMap<>();
        for (DataKeyEntity row : store.all()) {
            byRoot.computeIfAbsent(row.getRootKeyId(), r -> new ArrayList<>()).add(row);
        }
        List<String> unknown = new ArrayList<>();
        List<String> unopened = new ArrayList<>();
        int moved = 0;
        int underPrevious = 0;
        for (Map.Entry<String, List<DataKeyEntity>> group : byRoot.entrySet()) {
            String rootId = group.getKey();
            RootKey opener = root.opens(rootId) ? root
                    : previous != null && previous.opens(rootId) ? previous : null;
            if (opener == null) {
                unknown.add(rootId + " (" + group.getValue().size() + " key" + (group.getValue().size() == 1 ? "" : "s")
                        + ")");
                continue;
            }
            for (DataKeyEntity row : group.getValue()) {
                DataKey key;
                try {
                    key = open(row, opener);
                } catch (RuntimeException e) {
                    unopened.add(row.getId());
                    continue;
                }
                if (!root.id().equals(rootId)) {
                    RootKey.Wrapped again = root.wrap(key.material, context(row.getId(), row.getWsTenantName()));
                    store.rewrap(row.getId(), again.value(), again.rootKeyId(), now());
                    log.info("Key {} of tenant {} is now wrapped by root key {} (was {})", row.getId(),
                            row.getWsTenantName(), again.rootKeyId(), rootId);
                    moved++;
                    if (opener == previous) {
                        underPrevious++;
                    }
                }
            }
        }
        if (!unknown.isEmpty()) {
            throw new KeySetupException("Stored keys were wrapped by a root key that isn't configured: "
                    + String.join(", ", unknown) + ". Without it, what they sealed can't be read.",
                    "Set " + RootKeys.PREVIOUS_SETTING + " (WS_GATEWAY_PREVIOUS_ROOT_KEY) to that root key's reference;"
                            + " at start the gateway wraps them again with the current root key.");
        }
        if (!unopened.isEmpty()) {
            throw new KeySetupException("The root key " + root.id() + " doesn't open these stored keys: "
                    + String.join(", ", unopened) + ". Either the root key is the wrong one, or the stored keys were "
                    + "changed.", "Configure the root key they were wrapped with (or set it as "
                    + RootKeys.PREVIOUS_SETTING + " while moving to a new one).");
        }
        if (previous != null && underPrevious == 0) {
            log.info("No stored key is wrapped by the previous root key {} any more; {} can be removed",
                    previous.id(), RootKeys.PREVIOUS_SETTING);
        }
        return moved;
    }

    /** Unwraps a stored key and checks it belongs to its id and tenant. */
    private DataKey open(DataKeyEntity row, RootKey opener) {
        byte[] material = opener.unwrap(row.getWrapped(), row.getRootKeyId(), context(row.getId(), row.getWsTenantName()));
        if (material == null || material.length != LocalRootKey.KEY_BYTES
                || !same(check(material, row.getId(), row.getWsTenantName()), row.getCheckMac())) {
            throw new IllegalStateException("Key " + row.getId() + " doesn't match its check");
        }
        DataKey key = new DataKey(row.getId(), row.getWsTenantName(), material);
        keys.put(key.id, key);
        return key;
    }

    // ── Using keys ─────────────────────────────────────────────────────────────────────────────────────────

    /** The tenant's ACTIVE key id, made the first time the tenant needs one. */
    public String activeKeyId(String tenant) {
        requireTenant(tenant);
        Instant now = clock.instant();
        Active cached = active.get(tenant);
        if (cached != null && cached.at.plus(activeTtl).isAfter(now)) {
            return cached.id;
        }
        DataKeyEntity row = store.active(tenant).orElseGet(() -> makeFirst(tenant));
        material(row.getId());
        active.put(tenant, new Active(row.getId(), now));
        return row.getId();
    }

    private DataKeyEntity makeFirst(String tenant) {
        Fresh fresh = fresh(tenant, "gateway", "The tenant's first key");
        try {
            store.insertActive(fresh.row);
            keys.put(fresh.key.id, fresh.key);
            log.info("Made key {} for tenant {}", fresh.row.getId(), tenant);
            return fresh.row;
        } catch (DataKeyStore.ActiveKeyTakenException taken) {
            return store.active(tenant).orElseThrow(() -> new IllegalStateException(
                    "Tenant " + tenant + " has no active key after another one was made"));
        }
    }

    /** The key's bytes; throws {@link KeyUnavailableException} when the gateway doesn't have that key. */
    byte[] material(String keyId) {
        DataKey key = keys.get(keyId);
        if (key == null) {
            DataKeyEntity row = store.byId(keyId).orElseThrow(() -> new KeyUnavailableException(
                    "It was sealed with a key this gateway doesn't have (" + keyId + ")"));
            RootKey opener = root.opens(row.getRootKeyId()) ? root
                    : previous != null && previous.opens(row.getRootKeyId()) ? previous : null;
            if (opener == null) {
                throw new KeyUnavailableException("It was sealed with key " + keyId + ", which is wrapped by a root key "
                        + "this gateway doesn't have");
            }
            try {
                key = open(row, opener);
            } catch (RuntimeException e) {
                throw new KeyUnavailableException("Key " + keyId + " can't be opened");
            }
        }
        return key.material;
    }

    /** The tenant a key belongs to. */
    public String tenantOf(String keyId) {
        material(keyId);
        return keys.get(keyId).tenant;
    }

    /** A key for one purpose, made from a data key (HMAC-SHA256 of the purpose): no key is used for two things. */
    public byte[] purposeKey(String keyId, String purpose) {
        if (purpose == null || purpose.isBlank()) {
            throw new IllegalArgumentException("A derived key needs a purpose");
        }
        if (keyId == null || OLD_KEY.equals(keyId)) {
            return hmac(oldKey(), purpose);
        }
        return derived.computeIfAbsent(keyId + "\u0000" + purpose, k -> hmac(material(keyId), purpose)).clone();
    }

    /** The old key (what was sealed before keys had ids); throws when the old key setting isn't set. */
    byte[] oldKey() {
        if (oldKey == null) {
            throw new KeyUnavailableException("It was sealed before keys had ids, and the old key setting that "
                    + "opens it isn't set");
        }
        return oldKey;
    }

    public boolean hasOldKey() {
        return oldKey != null;
    }

    // ── Rotating ───────────────────────────────────────────────────────────────────────────────────────────

    /** What a rotation did: the new ACTIVE key, and the one it retired (null when the tenant had none). */
    public record Rotation(String newKeyId, String retiredKeyId) {
    }

    /**
     * Makes a new ACTIVE key for the tenant and retires the current one, which keeps opening and checking what it
     * sealed. Throws {@link DataKeyStore.ActiveKeyTakenException} when another rotation got there first.
     */
    public Rotation rotate(String tenant, String by, String reason) {
        requireTenant(tenant);
        String who = by == null || by.isBlank() ? "an administrator" : by;
        String why = reason == null || reason.isBlank() ? "Rotated" : reason.strip();
        if (why.length() > 500) {
            why = why.substring(0, 500);
        }
        String current = store.active(tenant).map(DataKeyEntity::getId).orElse(null);
        Fresh fresh = fresh(tenant, who, why);
        if (current == null) {
            store.insertActive(fresh.row);
        } else {
            store.rotate(tenant, current, fresh.row, now(), who);
        }
        keys.put(fresh.key.id, fresh.key);
        active.put(tenant, new Active(fresh.row.getId(), clock.instant()));
        log.info("Tenant {}: key {} is now active{}", tenant, fresh.row.getId(),
                current == null ? "" : " (" + current + " retired; it still opens what it sealed)");
        return new Rotation(fresh.row.getId(), current);
    }

    // ── What admins see ────────────────────────────────────────────────────────────────────────────────────

    /** A stored key as admins see it: never its bytes, wrapped or not. */
    public record KeyView(String id, String status, LocalDateTime createdAt, String createdBy, String reason,
                          LocalDateTime retiredAt, String retiredBy, String rootKeyId, LocalDateTime rewrappedAt) {
    }

    /** Where the root key is: never the key itself. */
    public record RootView(String kind, String where, String id, boolean development) {
    }

    public List<KeyView> keysOf(String tenant) {
        requireTenant(tenant);
        return store.ofTenant(tenant).stream().map(k -> new KeyView(k.getId(), k.getStatus(), k.getCreatedAt(),
                k.getCreatedBy(), k.getReason(), k.getRetiredAt(), k.getRetiredBy(), k.getRootKeyId(),
                k.getRewrappedAt())).toList();
    }

    public RootView root() {
        return new RootView(root.kind().name(), root.where(), root.id(), root.development());
    }

    /** The previous root key while it's set; null otherwise. */
    public RootView previousRoot() {
        return previous == null ? null
                : new RootView(previous.kind().name(), previous.where(), previous.id(), previous.development());
    }

    /** How many stored keys the last start wrapped again with the current root key. */
    public int rewrappedAtStart() {
        return rewrapped;
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────────

    private Fresh fresh(String tenant, String by, String reason) {
        byte[] material = new byte[LocalRootKey.KEY_BYTES];
        random.nextBytes(material);
        String id = newId();
        RootKey.Wrapped wrapped = root.wrap(material, context(id, tenant));
        DataKeyEntity row = DataKeyEntity.builder()
                .id(id)
                .wsTenantName(tenant)
                .status(DataKeyEntity.ACTIVE)
                .activeSlot(1)
                .wrapped(wrapped.value())
                .rootKeyId(wrapped.rootKeyId())
                .checkMac(check(material, id, tenant))
                .createdAt(now())
                .createdBy(by)
                .reason(reason)
                .build();
        return new Fresh(row, new DataKey(id, tenant, material));
    }

    private String newId() {
        StringBuilder s = new StringBuilder("dk-").append(DAY.format(clock.instant())).append('-');
        for (int i = 0; i < 8; i++) {
            s.append(BASE32[random.nextInt(BASE32.length)]);
        }
        return s.toString();
    }

    static byte[] context(String id, String tenant) {
        return (WRAP_CONTEXT + "|" + id + "|" + tenant).getBytes(StandardCharsets.UTF_8);
    }

    static String check(byte[] material, String id, String tenant) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(hmac(material, CHECK_PURPOSE + "|" + id + "|" + tenant));
    }

    private static boolean same(String a, String b) {
        return a != null && b != null
                && MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] hmac(byte[] key, String purpose) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(purpose.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    private static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static void requireTenant(String tenant) {
        if (tenant == null || tenant.isBlank() || tenant.length() > 255) {
            throw new IllegalArgumentException("A tenant is needed to use the gateway's keys");
        }
    }

    private LocalDateTime now() {
        return LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
    }

    private record Fresh(DataKeyEntity row, DataKey key) {
    }

    private record Active(String id, Instant at) {
    }

    /** A data key in memory; its bytes never leave this class except as derived keys. */
    private static final class DataKey {
        final String id;
        final String tenant;
        final byte[] material;

        DataKey(String id, String tenant, byte[] material) {
            this.id = id;
            this.tenant = tenant;
            this.material = material;
        }

        @Override
        public String toString() {
            return "DataKey[" + id + "]";
        }
    }
}
