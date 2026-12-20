package com.ws.wsAgenticSecurityGateway.audit.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * One entry of a tenant's chain of decision and approval records (engine plan, build order step 57). Each entry names
 * one record, holds the fingerprint of that record as it was stored, and a keyed seal over the entry before it and this
 * one, so a record edited or removed after it was written, or an entry changed or taken out, shows when the chain is
 * checked. Written in the same transaction as its record; never updated. Times are UTC. The table is made and read
 * through {@code RecordChain}; this class only declares it.
 */
@Entity
@Table(name = "audit_chain_link", schema = "ws_agentic_security",
        indexes = @Index(name = "idx_audit_chain_link_record", columnList = "record_table, record_id"))
@IdClass(AuditChainLinkEntity.Key.class)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class AuditChainLinkEntity {

    /** A tenant's chain and an entry's place in it. */
    @EqualsAndHashCode
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Key implements Serializable {
        private String tenant;
        private long seq;
    }

    @Id
    @Column(name = "tenant", nullable = false, length = 255)
    private String tenant;

    /** The entry's place in its tenant's chain: 1, 2, 3 and so on, with no gaps. */
    @Id
    @Column(name = "seq", nullable = false)
    private long seq;

    /** Which records the entry is for: LEDGER (the decision ledger) or TIMELINE (the audit timeline). */
    @Column(name = "record_table", nullable = false, length = 16)
    private String recordTable;

    @Column(name = "record_id", nullable = false)
    private java.util.UUID recordId;

    /** What the record is (its kind, as the gateway names it), so a removed record can still be named. */
    @Column(name = "record_kind", nullable = false, length = 60)
    private String recordKind;

    /** When the record says it happened, as stored, to the microsecond; empty when it has no time. */
    @Column(name = "record_at", nullable = false, length = 40)
    private String recordAt;

    /** The fingerprint of the record as stored: unpadded base64url SHA-256 of its canonical form. */
    @Column(name = "record_hash", nullable = false, length = 43)
    private String recordHash;

    /** The data key whose chain key sealed the entry (build order step 55). */
    @Column(name = "key_id", nullable = false, length = 40)
    private String keyId;

    /** The seal of the entry before this one; empty for the first. */
    @Column(name = "prev_mac", nullable = false, length = 43)
    private String prevMac;

    /** The entry's own seal: HMAC-SHA256 over the entry before it and this entry. */
    @Column(name = "mac", nullable = false, length = 43)
    private String mac;

    @Column(name = "linked_at", nullable = false)
    private LocalDateTime linkedAt;

    /**
     * True when the chain's end had been changed outside the gateway when this entry was added: the entry then
     * follows the last entry found, and the change stays on record (sealed with the entry).
     */
    @Column(name = "after_break", nullable = false)
    private boolean afterBreak;
}
