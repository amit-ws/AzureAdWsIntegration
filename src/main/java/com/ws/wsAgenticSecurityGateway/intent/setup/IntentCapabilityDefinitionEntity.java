package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One version of what an item declares, kept once per declared digest and never changed (engine M2, design section 4).
 * The texts are stored with every configured credential removed; the digests cover the declaration as read. Times are
 * UTC.
 */
@Entity
@Table(name = "intent_capability_definition", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_capability_definition_declared",
                columnNames = {"snapshot_id", "declared_s256"}))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentCapabilityDefinitionEntity {

    @Id
    private UUID id;

    @Column(name = "snapshot_id", nullable = false)
    private UUID snapshotId;

    @Column(name = "pin", nullable = false, length = 43)
    private String pin;

    @Column(name = "pin_format", nullable = false, length = 64)
    private String pinFormat;

    @Column(name = "declared_s256", nullable = false, length = 43)
    private String declaredS256;

    /** The definition's standard form, credentials removed; null only for one over 1 MiB (the sync row notes it). */
    @Column(name = "definition_text", columnDefinition = "text")
    private String definitionText;

    /** SERVER: name, title, version and instructions; CARD: the card as served; null for other kinds. */
    @Column(name = "declared_text", columnDefinition = "text")
    private String declaredText;

    /** CARD only: the signatures' headers. */
    @Column(name = "signature_summary", columnDefinition = "text")
    private String signatureSummary;

    @Column(name = "first_seen_at", nullable = false)
    private LocalDateTime firstSeenAt;

    @Column(name = "sync_id", nullable = false)
    private UUID syncId;
}
