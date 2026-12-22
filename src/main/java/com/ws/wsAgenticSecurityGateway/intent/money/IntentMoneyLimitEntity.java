package com.ws.wsAgenticSecurityGateway.intent.money;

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
 * Build order step 101: the most one request may move in one currency, as its own words set it ("up to $100"), kept
 * once its first step that moves money in that currency is checked. Every check of the request's money in that
 * currency takes this row first, so two checks, on one gateway copy or two, never both fit in the same room.
 */
@Entity
@Table(name = "intent_money_limit", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uq_intent_money_limit_task_currency",
                columnNames = {"task_id", "currency"}))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentMoneyLimitEntity {

    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    @Column(name = "task_id", nullable = false)
    private UUID taskId;

    /** The ISO 4217 code. */
    @Column(name = "currency", nullable = false, length = 3)
    private String currency;

    /** The most the request may move in this currency, in the currency's smallest unit. */
    @Column(name = "limit_minor", nullable = false)
    private long limitMinor;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;
}
