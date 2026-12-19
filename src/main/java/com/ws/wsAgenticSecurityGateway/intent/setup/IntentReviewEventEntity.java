package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.Immutable;
import org.springframework.data.domain.Persistable;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One entry in a label's history (engine M3), never changed or removed once written: a label written, approved,
 * changed or retired, with who did it, why, and the label's content at that version in its standard form, so any
 * version that ever decided a step can be read back. Times are UTC.
 */
@Entity
@Immutable
@Table(name = "intent_review_event", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_review_event_seq", columnNames = {"label_id", "seq"}),
        indexes = @Index(name = "ix_intent_review_event_label", columnList = "ws_tenant_name, label_id"))
@Getter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentReviewEventEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "label_id", nullable = false)
    private UUID labelId;

    /** The entry's place in its label's history: 1 for the first, one more for each after. */
    @Column(name = "seq", nullable = false)
    private int seq;

    /** The label's version this entry is about. */
    @Column(name = "label_version", nullable = false)
    private int labelVersion;

    /** DRAFTED, APPROVED, EDITED or RETIRED. */
    @Column(name = "event_type", nullable = false, length = 16)
    private String eventType;

    /** The label's state before; none when it was first written. */
    @Column(name = "from_status", length = 16)
    private String fromStatus;

    @Column(name = "to_status", nullable = false, length = 16)
    private String toStatus;

    /** Who did it: an admin's name, a reference pack, or the automatic development setup. */
    @Column(name = "actor", nullable = false)
    private String actor;

    /** SYSTEM or ADMIN. */
    @Column(name = "actor_kind", nullable = false, length = 16)
    private String actorKind;

    /** For a change a second admin approved (build order step 38): the admin who asked for it; {@code actor} approved. */
    @Column(name = "requested_by")
    private String requestedBy;

    @Column(name = "reason", columnDefinition = "text")
    private String reason;

    /** The label's content at this version, in its standard form, and its digest. */
    @Column(name = "label_json", nullable = false, columnDefinition = "text")
    private String labelJson;

    @Column(name = "label_s256", nullable = false, length = 43)
    private String labelS256;

    /** The fingerprint of the tool version the gateway saw when this happened, or null when it saw none. */
    @Column(name = "seen_pin", length = 43)
    private String seenPin;

    @Column(name = "at", nullable = false)
    private LocalDateTime at;

    /** Always new: history is only ever added to. */
    @Override
    @Transient
    public boolean isNew() {
        return true;
    }
}
