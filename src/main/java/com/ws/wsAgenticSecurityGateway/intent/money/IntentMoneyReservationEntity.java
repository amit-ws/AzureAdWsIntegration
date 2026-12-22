package com.ws.wsAgenticSecurityGateway.intent.money;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Build order step 101: an amount of money one step of a request counts against the request's limit in one currency.
 * It is reserved when the step is checked, kept while the step's card waits for the person, spent once the step is
 * sent (an answer that never came counts as sent) and given back when the step is refused, declined or isn't sent. A
 * reservation counts until it is spent, given back or past its time: one left behind by a step that never finished
 * stops counting on its own.
 */
@Entity
@Table(name = "intent_money_reservation", schema = "ws_agentic_security",
        indexes = {@Index(name = "ix_intent_money_reservation_task", columnList = "task_id, currency"),
                @Index(name = "ix_intent_money_reservation_hold", columnList = "hold_id")})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentMoneyReservationEntity {

    /** Counted, and not yet spent or given back. */
    public static final String RESERVED = "RESERVED";
    /** The step was sent. */
    public static final String SPENT = "SPENT";
    /** Given back: the step was refused, declined or not sent. */
    public static final String RELEASED = "RELEASED";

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

    /** The amount counted, in the currency's smallest unit. */
    @Column(name = "amount_minor", nullable = false)
    private long amountMinor;

    /** True when the step didn't say how much it moves, so it counts as the whole limit. */
    @Column(name = "whole_limit", nullable = false)
    private boolean wholeLimit;

    @Column(name = "state", nullable = false, length = 10)
    private String state;

    /** The card the step waits on, while it waits. */
    @Column(name = "hold_id")
    private UUID holdId;

    /** The step's tool, as agents see it. */
    @Column(name = "tool", nullable = false, length = 256)
    private String tool;

    /**
     * The step's exact call (its tool and inputs), so a later step that can only become the card already waiting on
     * that same call doesn't count it a second time.
     */
    @Column(name = "call_fingerprint", nullable = false, length = 64)
    private String callFingerprint;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    /** Until when a reservation still counts while it is neither spent nor given back. */
    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    @Column(name = "settled_at")
    private LocalDateTime settledAt;
}
