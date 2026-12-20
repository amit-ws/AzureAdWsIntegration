package com.ws.wsAgenticSecurityGateway.intent.setup;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** The kept versions of what each item declares, one per declared digest (engine M2). */
public interface IntentCapabilityDefinitionRepository extends JpaRepository<IntentCapabilityDefinitionEntity, UUID> {

    /** Keeps a version unless that row already keeps one with this declared digest; 1 when it was kept. */
    @Modifying
    @Query(value = "insert into ws_agentic_security.intent_capability_definition (id, snapshot_id, pin, pin_format, "
            + "declared_s256, definition_text, declared_text, signature_summary, first_seen_at, sync_id) "
            + "values (:id, :snapshotId, :pin, :pinFormat, :declaredS256, cast(:definitionText as text), "
            + "cast(:declaredText as text), cast(:signatureSummary as text), :firstSeenAt, :syncId) "
            + "on conflict (snapshot_id, declared_s256) do nothing", nativeQuery = true)
    int insertIfAbsent(@Param("id") UUID id, @Param("snapshotId") UUID snapshotId, @Param("pin") String pin,
                       @Param("pinFormat") String pinFormat, @Param("declaredS256") String declaredS256,
                       @Param("definitionText") String definitionText, @Param("declaredText") String declaredText,
                       @Param("signatureSummary") String signatureSummary,
                       @Param("firstSeenAt") LocalDateTime firstSeenAt, @Param("syncId") UUID syncId);

    /** The version a row keeps for this declared digest. */
    Optional<IntentCapabilityDefinitionEntity> findBySnapshotIdAndDeclaredS256(UUID snapshotId, String declaredS256);

    /** The current version of every row of one owner (the one matching each row's declared digest). */
    @Query("select d from IntentCapabilityDefinitionEntity d, IntentCapabilitySnapshotEntity s "
            + "where d.snapshotId = s.id and d.declaredS256 = s.declaredS256 and s.wsTenantName = :tenant "
            + "and s.protocol = :protocol and s.ownerName = :owner")
    List<IntentCapabilityDefinitionEntity> findCurrentForOwner(@Param("tenant") String tenant,
                                                               @Param("protocol") String protocol,
                                                               @Param("owner") String owner);

    /**
     * What one tool or skill declared at one version (build order step 46): the kept definitions of the row with this
     * key whose pin is this one. Rows of one key keep one definition per declared digest, so this is one text, or none
     * when the gateway never kept that version.
     */
    @Query("select d.definitionText from IntentCapabilityDefinitionEntity d, IntentCapabilitySnapshotEntity s "
            + "where d.snapshotId = s.id and s.wsTenantName = :tenant and s.protocol = :protocol "
            + "and s.ownerName = :owner and s.kind = :kind and s.upstreamKeyS256 = :keyS256 and d.pin = :pin")
    List<String> definitionsAt(@Param("tenant") String tenant, @Param("protocol") String protocol,
                               @Param("owner") String owner, @Param("kind") String kind,
                               @Param("keyS256") String keyS256, @Param("pin") String pin);

    /** How many versions one row keeps. */
    long countBySnapshotId(UUID snapshotId);

    /** Every version one row keeps, oldest first. */
    List<IntentCapabilityDefinitionEntity> findBySnapshotIdOrderByFirstSeenAtAsc(UUID snapshotId);

    /** For each version of these rows: its row, its pin and when it was first seen (no texts). */
    @Query("select d.snapshotId, d.pin, d.firstSeenAt from IntentCapabilityDefinitionEntity d "
            + "where d.snapshotId in :ids")
    List<Object[]> pinsOf(@Param("ids") Collection<UUID> ids);
}
