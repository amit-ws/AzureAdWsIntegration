package com.ws.wsAgenticSecurityGateway.intent.pack;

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
 * One entry of a config pack item's history (build order step 45), only ever added to: installed, approved, suspended,
 * back in force, removed; who did it (an admin, or the gateway itself), why and when. Times are UTC. Table auto-created
 * by Hibernate {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_pack_event", schema = "ws_agentic_security",
        indexes = @Index(name = "ix_intent_pack_event_item", columnList = "item_id, at"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentPackEventEntity {

    public static final String INSTALLED = "INSTALLED";
    public static final String APPROVED = "APPROVED";
    public static final String SUSPENDED = "SUSPENDED";
    public static final String RESUMED = "RESUMED";
    public static final String REMOVED = "REMOVED";
    /** A text's wording was edited (build order step 54): a draft's at once, a text in force's waiting for approval. */
    public static final String EDITED = "EDITED";
    /** A waiting edit of a text in force was dropped; the text in force is unchanged. */
    public static final String EDIT_DROPPED = "EDIT_DROPPED";

    public static final String ADMIN = "ADMIN";
    public static final String SYSTEM = "SYSTEM";

    @Id
    private UUID id;

    @Column(name = "item_id", nullable = false)
    private UUID itemId;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    @Column(name = "door_client_id", nullable = false, length = 128)
    private String doorClientId;

    @Column(name = "pack_name", nullable = false, length = 32)
    private String packName;

    @Column(name = "pack_version", nullable = false)
    private Integer packVersion;

    @Column(name = "kind", nullable = false, length = 16)
    private String kind;

    /** The item's version after this entry. */
    @Column(name = "item_version", nullable = false)
    private Long itemVersion;

    @Column(name = "body_s256", nullable = false, length = 43)
    private String bodyS256;

    /** The labels the item was bound to by this entry (approvals only), as JSON. */
    @Column(name = "bound", columnDefinition = "text")
    private String bound;

    /** Why it stopped deciding (suspensions only). */
    @Column(name = "cause", length = 32)
    private String cause;

    /** For a text's wording (build order step 54): the body this entry edited it to, or approved it with. */
    @Column(name = "body", columnDefinition = "text")
    private String body;

    /** The admin's subject, or "system". */
    @Column(name = "actor", nullable = false, length = 255)
    private String actor;

    @Column(name = "actor_name", length = 255)
    private String actorName;

    /** ADMIN or SYSTEM. */
    @Column(name = "actor_kind", nullable = false, length = 8)
    private String actorKind;

    @Column(name = "reason", nullable = false, length = 500)
    private String reason;

    @Column(name = "at", nullable = false)
    private LocalDateTime at;
}
