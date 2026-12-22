package com.ws.wsAgenticSecurityGateway.intent.setup;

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
 * Build order step 98: a reviewed read tool an admin set the gateway to find a send's recipient with, from a name the
 * person wrote ("the finance team"): which input takes the name, which field of its answer gives the address, and how
 * many times a minute the gateway may run it. A removed one stays, with who removed it and when.
 */
@Entity
@Table(name = "intent_resolver", schema = "ws_agentic_security",
        indexes = @Index(name = "ix_intent_resolver_tenant", columnList = "ws_tenant_name, removed_at"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentResolverEntity {

    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    /** The tool as agents see it. */
    @Column(name = "public_name", nullable = false, length = 256)
    private String publicName;

    /** The server the tool is on, and the tool by the name its server gives it. */
    @Column(name = "server_name", nullable = false, length = 256)
    private String serverName;

    @Column(name = "tool_name", nullable = false, length = 256)
    private String toolName;

    /** The tool's input that takes the name. */
    @Column(name = "name_input", nullable = false, length = 128)
    private String nameInput;

    /** The field of the tool's answer, by its path, that gives the address. */
    @Column(name = "answer_field", nullable = false, length = 256)
    private String answerField;

    @Column(name = "per_minute", nullable = false)
    private int perMinute;

    @Column(name = "created_by", nullable = false, length = 256)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "removed_by", length = 256)
    private String removedBy;

    @Column(name = "removed_at")
    private LocalDateTime removedAt;
}
