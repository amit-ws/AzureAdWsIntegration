package com.ws.wsAgenticSecurityGateway.intent.binding;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One value a request's read brought back (build order step 97): bound to the request, when it came back in a field
 * the system writes of an answer to a read the request itself pointed at, or only seen, with why it isn't bound. Each
 * row is a link of the request's keyed binding chain ({@link BindingChain}). The values themselves are kept sealed
 * with the request's own key; a later step's value is found by its keyed match, never by the value.
 */
@Entity
@Table(name = "intent_task_binding", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_task_binding_seq", columnNames = {"task_id", "seq"}),
        indexes = @Index(name = "ix_intent_task_binding_task", columnList = "ws_tenant_name, task_id"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentBindingEntity {

    /** Bound: a later step may use it as the request value it came through. */
    public static final String BOUND = "BOUND";
    /** Only seen: kept so a refusal can say where the value came from. */
    public static final String SEEN = "SEEN";

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "task_id", nullable = false)
    private UUID taskId;

    /** Its place in the request's chain, from 1. */
    @Column(name = "seq", nullable = false)
    private int seq;

    /** {@link #BOUND} or {@link #SEEN}. */
    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** Why a seen value isn't bound ({@link Bindings.NotBound}); null for a bound one. */
    @Column(name = "why", length = 32)
    private String why;

    /** The door's role whose kind the value is of: what a step acts on, or who it goes to. */
    @Column(name = "role", nullable = false, length = 16)
    private String role;

    /** The value's keyed match within the request, so a later step's value is found without keeping it plain. */
    @Column(name = "value_match", nullable = false, length = 64)
    private String valueMatch;

    /** The value as its kind shows it, sealed with the request's key. */
    @Column(name = "value_text", length = 2048)
    private String valueText;

    /** The read that brought it back: its record, server, tool and the field. */
    @Column(name = "source_correlation", length = 64)
    private String sourceCorrelation;
    @Column(name = "source_owner", nullable = false, length = 256)
    private String sourceOwner;
    @Column(name = "source_tool", nullable = false, length = 256)
    private String sourceTool;
    @Column(name = "source_path", nullable = false, length = 512)
    private String sourcePath;

    /** Which record of the answer held it: its place in the answer's first list (0 for an answer with none). */
    @Column(name = "record_index", nullable = false)
    private int recordIndex;

    /**
     * For a bound value: the record's plain values in fields the system writes, by field name, as JSON sealed with the
     * request's key: what a step acting on the value must agree with (its amount and currency).
     */
    @Column(name = "record_text", length = 4096)
    private String recordText;

    /**
     * For a bound value (build order step 113): the keyed matches of the values the person typed that it traces to,
     * through the reads that brought it back, one space between two; null for a value only seen, and for one bound
     * before then, which traces to none.
     */
    @Column(name = "root_matches", length = 640)
    private String rootMatches;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    /** This row's link in the request's chain: a keyed check over it and the link before it. */
    @Column(name = "link", nullable = false, length = 64)
    private String link;
}
