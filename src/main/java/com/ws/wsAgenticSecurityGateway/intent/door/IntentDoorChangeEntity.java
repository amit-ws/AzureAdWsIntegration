package com.ws.wsAgenticSecurityGateway.intent.door;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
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
 * One entry in a door's history (build order step 44), never changed or removed once written: the door as it was after
 * the change, the setting before it, and who made it, when and why. The door's latest entry is what the gateway uses.
 * Each version appears once per door. Kinds: SEED (the default door, stored by the gateway), ADDED, CHANGED, REMOVED and
 * RESTORED. Times are UTC.
 */
@Entity
@Immutable
@Table(name = "intent_door_change", schema = "ws_agentic_security",
        // the version key also serves the history pages, newest version first
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_door_change_version",
                columnNames = {"door_id", "to_version"}))
@Getter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentDoorChangeEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Column(name = "door_id", nullable = false)
    private UUID doorId;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    @Column(name = "client_id", nullable = false, length = 128)
    private String clientId;

    /** SEED, ADDED, CHANGED, REMOVED or RESTORED. */
    @Column(name = "kind", nullable = false, length = 8)
    private String kind;

    /** What the change touched, comma-separated: name, words, channel, setting. */
    @Column(name = "changes", length = 64)
    private String changes;

    @Column(name = "display_name", nullable = false, length = 60)
    private String displayName;

    @Column(name = "takes_words", nullable = false)
    private Boolean takesWords;

    @Column(name = "approvals_channel", length = 128)
    private String approvalsChannel;

    /** The door's time zone after the change; null means UTC (build order step 61). */
    @Column(name = "time_zone", length = 64)
    private String timeZone;

    /**
     * What a new message does while an answer runs, after the change (build order step 73): ONE_AT_A_TIME, or null
     * for the default, END_EARLIER.
     */
    @Column(name = "newer_message", length = 16)
    private String newerMessage;

    /** The setting after the change: FOLLOW, OFF, WATCH or ON. */
    @Column(name = "to_setting", nullable = false, length = 8)
    private String toSetting;

    /** The setting before; none for the door's first entry. */
    @Column(name = "from_setting", length = 8)
    private String fromSetting;

    /** ACTIVE or REMOVED, after the change. */
    @Column(name = "status", nullable = false, length = 8)
    private String status;

    @Column(name = "to_version", nullable = false)
    private Long toVersion;

    @Column(name = "changed_at", nullable = false)
    private LocalDateTime changedAt;

    /** The admin's subject, or "system". */
    @Column(name = "changed_by", nullable = false, length = 255)
    private String changedBy;

    /** The admin's user name, for people reading the history. */
    @Column(name = "changed_by_name", length = 255)
    private String changedByName;

    @Column(name = "reason", nullable = false, length = 500)
    private String reason;

    @Column(name = "request_id", length = 64)
    private String requestId;

    /** Always new: history is only ever added to. */
    @Override
    @Transient
    public boolean isNew() {
        return true;
    }
}
