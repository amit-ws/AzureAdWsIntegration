package com.ws.wsAgenticSecurityGateway.intent.door;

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
 * A tenant's door as stored (build order step 44): one row per sign-in app the tenant set up as a way in, the row a
 * change locks, and a quick read. What the gateway uses is the door's latest history entry
 * ({@link IntentDoorChangeEntity}); this row must agree with it, and a disagreement is reported as a change made outside
 * the gateway. Settings are the plain strings FOLLOW, OFF, WATCH and ON; statuses ACTIVE and REMOVED. Times are UTC.
 * Table auto-created by Hibernate {@code ddl-auto: update}; its keys are checked at startup.
 */
@Entity
@Table(name = "intent_door", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_door_tenant_client",
                columnNames = {"ws_tenant_name", "client_id"}))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentDoorEntity {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    /** The sign-in app's id: the {@code azp} its people's sign-ins carry. */
    @Column(name = "client_id", nullable = false, length = 128)
    private String clientId;

    @Column(name = "display_name", nullable = false, length = 60)
    private String displayName;

    /** Whether its sign-in may carry the person's own words and start a request. */
    @Column(name = "takes_words", nullable = false)
    private Boolean takesWords;

    /** The app id of the door whose app answers this door's approvals; none for a door that takes no words. */
    @Column(name = "approvals_channel", length = 128)
    private String approvalsChannel;

    /** The door's time zone, an IANA name such as Europe/Paris, or UTC; null means UTC (build order step 61). */
    @Column(name = "time_zone", length = 64)
    private String timeZone;

    /**
     * What a new message does while an answer to an earlier one in the same conversation is running (build order step
     * 73): ONE_AT_A_TIME, or null for the default, END_EARLIER.
     */
    @Column(name = "newer_message", length = 16)
    private String newerMessage;

    /** FOLLOW, OFF, WATCH or ON. */
    @Column(name = "setting", nullable = false, length = 8)
    private String setting;

    /** ACTIVE or REMOVED. */
    @Column(name = "status", nullable = false, length = 8)
    private String status;

    /** 1 for the door's first entry; one more for each change. */
    @Column(name = "version", nullable = false)
    private Long version;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    /** The admin's subject, or "system" for the default door's first entry. */
    @Column(name = "updated_by", nullable = false, length = 255)
    private String updatedBy;

    @Column(name = "reason", nullable = false, length = 500)
    private String reason;
}
