package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Whether a tool or skill changed since its label was approved (build order step 35). Each reviewed label (Approved,
 * or Stale) keeps the fingerprint of the tool version it was approved for; a tool that, at the label's address,
 * declares another version now is flagged so an admin checks the label still describes it. This replaces the baseline
 * of build order step 27, which held a tool against the first version the gateway kept from it (trust on first use)
 * because labels then carried no fingerprint: a label's own approved version is the exact one a person reviewed, so a
 * tool that had already changed before the gateway first saw it is caught too. Shown only: nothing is decided from it
 * (the automatic version check flags the label Stale; it still decides).
 *
 * <p>A tool with no reviewed label at its address isn't flagged here: it is not reviewed, which every view already
 * says.
 */
@Component
public class DeclaredBaseline {

    private static final String ACTIVE = SnapshotDiff.ACTIVE;

    private final IntentCapabilitySnapshotRepository snapshots;
    private final LabelStore labels;

    public DeclaredBaseline(IntentCapabilitySnapshotRepository snapshots, LabelStore labels) {
        this.snapshots = snapshots;
        this.labels = labels;
    }

    /**
     * One reviewed label whose tool, at the label's address, declares another version than the one it was approved for.
     *
     * @param item          the kept row of the tool
     * @param kind          TOOL or SKILL
     * @param publishedName the name the gateway publishes it under
     * @param labelId       the label
     * @param labelVersion  the label's version
     * @param approvedPin   the fingerprint of the version the label was approved for
     * @param approvedAt    when the label was approved, or null
     * @param lastChangedAt when the tool's definition last changed (UTC)
     * @param changes       how many times the tool's definition changed since the gateway first kept it
     */
    public record Changed(UUID item, String kind, String publishedName, UUID labelId, int labelVersion,
                          String approvedPin, Instant approvedAt, LocalDateTime lastChangedAt, int changes) {
    }

    /**
     * Of these kept rows, the listed tools and skills whose reviewed label at the row's address was approved for
     * another version than the one they declare now, by row.
     */
    public Map<UUID, Changed> byItem(Collection<IntentCapabilitySnapshotEntity> rows) {
        Map<UUID, Changed> out = new LinkedHashMap<>();
        Map<String, Map<String, IntentLabelEntity>> reviewedByTenant = new HashMap<>();
        for (IntentCapabilitySnapshotEntity row : rows) {
            if (!listed(row)) {
                continue;
            }
            Map<String, IntentLabelEntity> reviewed = reviewedByTenant.computeIfAbsent(row.getWsTenantName(),
                    this::reviewed);
            IntentLabelEntity l = reviewed.get(at(row.getProtocol(), row.getOwnerName(), row.getKind(),
                    row.getUpstreamKeyS256(), row.getEndpointS256()));
            if (l != null && !row.getPin().equals(l.getPin())) {
                out.put(row.getId(), new Changed(row.getId(), row.getKind(), row.getPublishedName(), l.getId(),
                        l.getVersion(), l.getPin(), l.getApprovedAt() == null ? null
                        : l.getApprovedAt().toInstant(ZoneOffset.UTC), row.getLastChangedAt(), row.getChangeCount()));
            }
        }
        return out;
    }

    /**
     * Of these labels of one tenant, the reviewed ones whose tool, at the label's address, declares another version
     * than the one they were approved for, by label.
     */
    public Map<UUID, Changed> byLabel(String tenant, Collection<StoredLabel> list) {
        if (tenant == null || list == null || list.isEmpty()) {
            return Map.of();
        }
        Map<String, IntentCapabilitySnapshotEntity> seen = new HashMap<>();
        for (IntentCapabilitySnapshotEntity row : snapshots.findByWsTenantNameAndKindInAndStatus(tenant,
                LabelStore.LABELLED_KINDS, ACTIVE)) {
            if (listed(row)) {
                seen.put(at(row.getProtocol(), row.getOwnerName(), row.getKind(), row.getUpstreamKeyS256(),
                        row.getEndpointS256()), row);
            }
        }
        Map<UUID, Changed> out = new LinkedHashMap<>();
        for (StoredLabel s : list) {
            if (s == null || !s.status().applies() || s.endpointS256() == null || s.pin() == null) {
                continue;
            }
            IntentCapabilitySnapshotEntity row = seen.get(at(s.protocol(), s.owner(), s.label().type().name(),
                    Pins.s256(s.key()), s.endpointS256()));
            if (row != null && !row.getPin().equals(s.pin())) {
                out.put(s.id(), new Changed(row.getId(), row.getKind(), row.getPublishedName(), s.id(), s.version(),
                        s.pin(), s.approvedAt(), row.getLastChangedAt(), row.getChangeCount()));
            }
        }
        return out;
    }

    /** The tenant's reviewed labels (Approved or Stale), by registration key and address. */
    private Map<String, IntentLabelEntity> reviewed(String tenant) {
        Map<String, IntentLabelEntity> out = new HashMap<>();
        if (tenant == null) {
            return out;
        }
        for (IntentLabelEntity l : labels.rows(tenant)) {
            LabelStatus status = LabelStatus.of(l.getStatus());
            if (status != null && status.applies() && l.getPin() != null) {
                out.put(at(l.getProtocol(), l.getOwnerName(), l.getKind(), l.getUpstreamKeyS256(),
                        l.getEndpointS256()), l);
            }
        }
        return out;
    }

    /**
     * A listed tool, skill, prompt, resource or address template (build order step 85) with a version and an address:
     * only those can be held against a label.
     */
    private static boolean listed(IntentCapabilitySnapshotEntity row) {
        return row != null && ACTIVE.equals(row.getStatus()) && row.getPublishedName() != null
                && row.getPin() != null && row.getEndpointS256() != null
                && LabelStore.LABELLED_KINDS.contains(row.getKind());
    }

    private static String at(String protocol, String owner, String kind, String keyS256, String endpointS256) {
        return protocol + "\u0000" + owner + "\u0000" + kind + "\u0000" + keyS256 + "\u0000" + endpointS256;
    }
}
