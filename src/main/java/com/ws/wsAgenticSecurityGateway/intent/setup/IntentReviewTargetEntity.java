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
 * The time target for one server's or agent's review queue (build order step 42): how many days an admin has to
 * review a draft after the gateway writes it, so onboarding a large server is a bounded review with a date, not an open
 * list. One row per server or agent at most; without one the gateway's default applies. Times are UTC. The table is
 * created by Hibernate {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_review_target", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_review_target_owner",
                columnNames = {"ws_tenant_name", "protocol", "owner_name"}))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentReviewTargetEntity {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** MCP or A2A. */
    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;

    @Column(name = "owner_name", nullable = false)
    private String ownerName;

    /** Days from when a draft is written to when it is due, 1 to 90. */
    @Column(name = "days", nullable = false)
    private int days;

    @Column(name = "set_by", nullable = false)
    private String setBy;

    @Column(name = "set_by_sub")
    private String setBySub;

    @Column(name = "set_at", nullable = false)
    private LocalDateTime setAt;
}
