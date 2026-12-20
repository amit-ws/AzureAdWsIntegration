package com.ws.wsAgenticSecurityGateway.common.crypto;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Data keys kept in memory for tests, with the database's one-ACTIVE-key-per-tenant rule. Rows are copied in and out,
 * so a test changing a row it read changes nothing stored (as with the database); {@link #raw} reaches the stored rows
 * for tests that tamper with them.
 */
public class MemoryDataKeyStore implements DataKeyStore {

    private final Map<String, DataKeyEntity> rows = new LinkedHashMap<>();
    private boolean oneActiveRule = true;

    @Override
    public synchronized List<DataKeyEntity> all() {
        return rows.values().stream().map(MemoryDataKeyStore::copy).toList();
    }

    @Override
    public synchronized Optional<DataKeyEntity> byId(String id) {
        return Optional.ofNullable(rows.get(id)).map(MemoryDataKeyStore::copy);
    }

    @Override
    public synchronized Optional<DataKeyEntity> active(String tenant) {
        return rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(tenant) && Integer.valueOf(1).equals(r.getActiveSlot()))
                .findFirst().map(MemoryDataKeyStore::copy);
    }

    @Override
    public synchronized List<DataKeyEntity> ofTenant(String tenant) {
        List<DataKeyEntity> out = new ArrayList<>();
        for (DataKeyEntity r : rows.values()) {
            if (r.getWsTenantName().equals(tenant)) {
                out.add(copy(r));
            }
        }
        out.sort(Comparator.comparing(DataKeyEntity::getCreatedAt).reversed());
        return out;
    }

    @Override
    public synchronized void insertActive(DataKeyEntity key) {
        if (active(key.getWsTenantName()).isPresent()) {
            throw new ActiveKeyTakenException("The tenant already has an active key");
        }
        rows.put(key.getId(), copy(key));
    }

    @Override
    public synchronized void rotate(String tenant, String currentId, DataKeyEntity next, LocalDateTime at, String by) {
        DataKeyEntity current = rows.get(currentId);
        if (current == null || !current.getWsTenantName().equals(tenant)
                || !Integer.valueOf(1).equals(current.getActiveSlot())) {
            throw new ActiveKeyTakenException("The active key changed");
        }
        current.setStatus(DataKeyEntity.RETIRED);
        current.setActiveSlot(null);
        current.setRetiredAt(at);
        current.setRetiredBy(by);
        rows.put(next.getId(), copy(next));
    }

    @Override
    public synchronized void rewrap(String id, String wrapped, String rootKeyId, LocalDateTime at) {
        DataKeyEntity row = rows.get(id);
        row.setWrapped(wrapped);
        row.setRootKeyId(rootKeyId);
        row.setRewrappedAt(at);
    }

    @Override
    public synchronized boolean enforcesOneActive() {
        return oneActiveRule;
    }

    /** Makes the store say its one-active rule is missing (a database whose constraint was dropped). */
    public synchronized void dropOneActiveRule() {
        oneActiveRule = false;
    }

    /** The stored row itself, for tests that tamper with it. */
    public synchronized DataKeyEntity raw(String id) {
        return rows.get(id);
    }

    public synchronized int size() {
        return rows.size();
    }

    static DataKeyEntity copy(DataKeyEntity r) {
        return DataKeyEntity.builder()
                .id(r.getId())
                .wsTenantName(r.getWsTenantName())
                .status(r.getStatus())
                .activeSlot(r.getActiveSlot())
                .wrapped(r.getWrapped())
                .rootKeyId(r.getRootKeyId())
                .checkMac(r.getCheckMac())
                .createdAt(r.getCreatedAt())
                .createdBy(r.getCreatedBy())
                .reason(r.getReason())
                .retiredAt(r.getRetiredAt())
                .retiredBy(r.getRetiredBy())
                .rewrappedAt(r.getRewrappedAt())
                .build();
    }
}
