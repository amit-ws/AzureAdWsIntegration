package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.common.crypto.KeyUnavailableException;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Each tenant's chain of decision and approval records (engine plan, build order step 57; NIST AU-9 and AU-10, ISO
 * 27001 A.8.15). Every decision and every intent record is added to its tenant's chain in the same transaction it is
 * written in: an entry names the record, holds the fingerprint of the record as stored, and a keyed seal over the entry
 * before it and this one. A record edited or removed afterwards, an entry changed or taken out, or entries added from
 * outside the gateway, then show when the chain is checked ({@code RecordsCheckService}).
 *
 * <p>The seals use a key made for this purpose from the tenant's data key (build order step 55), named on every entry,
 * so a rotated key goes on sealing new entries while the retired one still checks the old ones. The chain's end is
 * sealed too, and locked while entries are added, so entries follow the order their records were committed in and a
 * record that isn't committed leaves no gap.
 *
 * <p>When the end was changed outside the gateway (its seal doesn't match, or it isn't the last entry), records keep
 * being written: new entries follow the last entry found, and the first of them is marked, sealed with the mark, so the
 * change stays on record for the check.
 */
@Slf4j
@Service
public class RecordChain {

    /** What the chain's keys are made for, from each tenant's data keys. */
    public static final String PURPOSE = "record-chain";
    static final String LINK_FORM = "link-v1";
    static final String HEAD_FORM = "head-v1";
    static final String SCHEMA = "ws_agentic_security";

    /** One record to add: which table it is in and its id. */
    public record Entry(StoredRows.Table table, UUID id) {

        /** A decision-ledger record. */
        public static Entry ledger(UUID id) {
            return new Entry(StoredRows.Table.LEDGER, id);
        }

        /** An audit-timeline record. */
        public static Entry timeline(UUID id) {
            return new Entry(StoredRows.Table.TIMELINE, id);
        }
    }

    /** One entry of a chain, as stored. */
    public record Link(String tenant, long seq, StoredRows.Table table, UUID recordId, String recordKind,
                       String recordAt, String recordHash, String keyId, String prevMac, String mac,
                       LocalDateTime linkedAt, boolean afterBreak) {
    }

    /** The end of a chain, as stored. */
    public record Head(String tenant, long lastSeq, String lastMac, String keyId, String headMac,
                       LocalDateTime startedAt, LocalDateTime updatedAt) {
    }

    /** Where new entries go on from: the last place and seal, and whether the end was found changed. */
    record Position(long seq, String mac, boolean broken) {
    }

    private final JdbcTemplate jdbc;
    private final SecretCryptoService crypto;
    private final TransactionOperations ownTransactions;
    private final Clock clock;

    @Autowired
    public RecordChain(JdbcTemplate jdbc, SecretCryptoService crypto, PlatformTransactionManager transactionManager,
                       @Value("${ws.gateway.audit.must-write-timeout:5s}") Duration timeout) {
        this(jdbc, crypto, MustWriteRecords.template(transactionManager, timeout), Clock.systemUTC());
    }

    RecordChain(JdbcTemplate jdbc, SecretCryptoService crypto, TransactionOperations ownTransactions, Clock clock) {
        this.jdbc = jdbc;
        this.crypto = crypto;
        this.ownTransactions = ownTransactions;
        this.clock = clock;
    }

    /** Whether timeline records of this kind are chained: decisions and every intent record. */
    public static boolean chained(AuditEventType type) {
        return type == AuditEventType.PDP_DECISION_RENDERED || (type != null && type.name().startsWith("INTENT_"));
    }

    /** The chain a tenant's records go in (the gateway files records of no tenant under "system"). */
    public static String chainOf(String tenant) {
        return tenant == null || tenant.isBlank() ? "system" : tenant;
    }

    // ── Writing ─────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Saves records and adds them to their tenant's chain in one transaction of its own, within the must-write time
     * limit (a record written in the background). Throws when either can't be done; then neither is kept.
     */
    public void saveChained(String tenant, Runnable saves, Supplier<List<Entry>> entries) {
        ownTransactions.executeWithoutResult(status -> {
            saves.run();
            link(tenant, entries.get());
        });
    }

    /**
     * Adds records, already saved and flushed in the current transaction, to the end of their tenant's chain, in the
     * order given. Runs only inside the records' own transaction, so the entries commit with them or not at all.
     */
    public void link(String tenant, List<Entry> entries) {
        if (entries == null || entries.isEmpty()) {
            return;
        }
        if (!TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("Records are chained only inside the transaction that writes them");
        }
        String chain = chainOf(tenant);
        Map<Entry, StoredRows.Row> stored = new HashMap<>();
        for (StoredRows.Table table : StoredRows.Table.values()) {
            List<UUID> ids = entries.stream().filter(e -> e.table() == table).map(Entry::id).toList();
            if (!ids.isEmpty()) {
                StoredRows.read(jdbc, table, ids).forEach((id, row) -> stored.put(new Entry(table, id), row));
            }
        }
        Position from = endFor(chain);
        String keyId = crypto.activeKeyId(chain);
        byte[] key = crypto.purposeKey(keyId, PURPOSE);
        LocalDateTime at = now();
        long seq = from.seq();
        String prev = from.mac();
        boolean afterBreak = from.broken();
        for (Entry e : entries) {
            StoredRows.Row row = stored.get(e);
            if (row == null) {
                throw new IllegalStateException("A record to be chained isn't in the database");
            }
            seq++;
            String kind = orEmpty(row.text("event_type"));
            String recordAt = orEmpty(row.text("timestamp"));
            String hash = row.hash();
            String mac = linkMac(key, chain, seq, e.table(), e.id(), kind, recordAt, hash, prev, at, afterBreak);
            jdbc.update("insert into " + SCHEMA + ".audit_chain_link (tenant, seq, record_table, record_id, "
                            + "record_kind, record_at, record_hash, key_id, prev_mac, mac, linked_at, after_break) "
                            + "values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    chain, seq, e.table().name(), e.id(), kind, recordAt, hash, keyId, prev, mac, at, afterBreak);
            prev = mac;
            afterBreak = false;
        }
        jdbc.update("update " + SCHEMA + ".audit_chain_head set last_seq = ?, last_mac = ?, key_id = ?, head_mac = ?, "
                        + "started_at = coalesce(started_at, ?), updated_at = ? where tenant = ?",
                seq, prev, keyId, headMac(key, chain, seq, prev), at, at, chain);
    }

    /**
     * Locks the chain's end (making it the first time) and says where new entries go on from. When the end doesn't
     * match its seal or the last entry, they go on from the last entry, marked.
     */
    Position endFor(String chain) {
        Optional<Head> locked = lockedHead(chain);
        if (locked.isEmpty()) {
            jdbc.update("insert into " + SCHEMA + ".audit_chain_head (tenant, last_seq, last_mac, head_mac, updated_at) "
                    + "values (?, 0, '', '', ?) on conflict (tenant) do nothing", chain, now());
            locked = lockedHead(chain);
        }
        Head head = locked.orElseThrow(() -> new IllegalStateException("The record chain's end can't be locked"));
        Optional<Link> last = lastLink(chain);
        boolean sealed = headSealed(head);
        boolean matches = last.map(l -> l.seq() == head.lastSeq() && l.mac().equals(head.lastMac()))
                .orElse(head.lastSeq() == 0 && head.lastMac().isEmpty());
        if (sealed && matches) {
            return new Position(head.lastSeq(), head.lastMac(), false);
        }
        long seq = last.map(Link::seq).orElse(0L);
        String mac = last.map(Link::mac).orElse("");
        log.error("Record chain of tenant {}: its end was changed outside the gateway (it names entry {}, the last "
                        + "entry is {}{}). New records follow the last entry, and the change is kept on record.",
                chain, head.lastSeq(), seq, sealed ? "" : ", and its seal doesn't match");
        return new Position(seq, mac, true);
    }

    // ── Reading and checking ────────────────────────────────────────────────────────────────────────────────

    /** The chain's end, if the chain has one. */
    public Optional<Head> head(String chain) {
        return jdbc.query("select * from " + SCHEMA + ".audit_chain_head where tenant = ?", HEADS, chain)
                .stream().findFirst();
    }

    /** Up to {@code limit} entries from place {@code fromSeq} on, in order. */
    public List<Link> links(String chain, long fromSeq, int limit) {
        return jdbc.query("select * from " + SCHEMA + ".audit_chain_link where tenant = ? and seq >= ? "
                + "order by seq limit ?", LINKS, chain, fromSeq, limit);
    }

    /** The entry at one place, if there is one. */
    public Optional<Link> link(String chain, long seq) {
        return jdbc.query("select * from " + SCHEMA + ".audit_chain_link where tenant = ? and seq = ?", LINKS, chain,
                seq).stream().findFirst();
    }

    /** The chain's last entry, if it has any. */
    public Optional<Link> lastLink(String chain) {
        return jdbc.query("select * from " + SCHEMA + ".audit_chain_link where tenant = ? order by seq desc limit 1",
                LINKS, chain).stream().findFirst();
    }

    /** What checking one entry's own seal found. */
    public enum SealCheck { MATCHES, CHANGED, KEY_MISSING }

    /** Whether an entry's seal still matches what it seals. */
    public SealCheck checkLink(Link link) {
        byte[] key;
        try {
            key = crypto.purposeKey(link.keyId(), PURPOSE);
        } catch (KeyUnavailableException | IllegalArgumentException e) {
            return SealCheck.KEY_MISSING;
        }
        String expected = linkMac(key, link.tenant(), link.seq(), link.table(), link.recordId(), link.recordKind(),
                link.recordAt(), link.recordHash(), link.prevMac(), link.linkedAt(), link.afterBreak());
        return same(expected, link.mac()) ? SealCheck.MATCHES : SealCheck.CHANGED;
    }

    /** Whether the chain's end still matches its seal (an end with nothing written yet matches). */
    public boolean headSealed(Head head) {
        if (head.lastSeq() == 0 && head.lastMac().isEmpty() && head.headMac().isEmpty()) {
            return true;
        }
        if (head.keyId() == null || head.keyId().isBlank()) {
            return false;
        }
        try {
            byte[] key = crypto.purposeKey(head.keyId(), PURPOSE);
            return same(headMac(key, head.tenant(), head.lastSeq(), head.lastMac()), head.headMac());
        } catch (KeyUnavailableException | IllegalArgumentException e) {
            return false;
        }
    }

    // ── Seals ───────────────────────────────────────────────────────────────────────────────────────────────

    static String linkMac(byte[] key, String chain, long seq, StoredRows.Table table, UUID id, String kind,
                          String recordAt, String hash, String prev, LocalDateTime linkedAt, boolean afterBreak) {
        List<Object> sealed = new ArrayList<>(List.of(LINK_FORM, chain, seq, table == null ? "" : table.name(),
                String.valueOf(id),
                orEmpty(kind), orEmpty(recordAt), orEmpty(hash), orEmpty(prev),
                linkedAt == null ? "" : StoredRows.MICROS.format(linkedAt), afterBreak));
        return hmac(key, CanonicalJson.bytes(sealed));
    }

    static String headMac(byte[] key, String chain, long seq, String lastMac) {
        return hmac(key, CanonicalJson.bytes(List.of(HEAD_FORM, chain, seq, orEmpty(lastMac))));
    }

    static String hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(data));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    private static boolean same(String a, String b) {
        return a != null && b != null && MessageDigest.isEqual(a.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private Optional<Head> lockedHead(String chain) {
        return jdbc.query("select * from " + SCHEMA + ".audit_chain_head where tenant = ? for update", HEADS, chain)
                .stream().findFirst();
    }

    /** The table an entry names; null when it names none the gateway writes (the entry was changed). */
    static StoredRows.Table table(String name) {
        for (StoredRows.Table t : StoredRows.Table.values()) {
            if (t.name().equals(name)) {
                return t;
            }
        }
        return null;
    }

    private LocalDateTime now() {
        return LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }

    private static final RowMapper<Head> HEADS = (rs, n) -> new Head(rs.getString("tenant"), rs.getLong("last_seq"),
            orEmpty(rs.getString("last_mac")), rs.getString("key_id"), orEmpty(rs.getString("head_mac")),
            rs.getObject("started_at", LocalDateTime.class), rs.getObject("updated_at", LocalDateTime.class));

    private static final RowMapper<Link> LINKS = (rs, n) -> new Link(rs.getString("tenant"), rs.getLong("seq"),
            table(rs.getString("record_table")), rs.getObject("record_id", UUID.class),
            orEmpty(rs.getString("record_kind")), orEmpty(rs.getString("record_at")),
            orEmpty(rs.getString("record_hash")), rs.getString("key_id"), orEmpty(rs.getString("prev_mac")),
            orEmpty(rs.getString("mac")), rs.getObject("linked_at", LocalDateTime.class), rs.getBoolean("after_break"));
}
