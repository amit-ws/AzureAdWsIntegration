package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilitySnapshotEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilitySnapshotRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentLabelDraftEntity;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentLabelDraftRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPack;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStrictness;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;

/**
 * What the dashboard's Intent setup page reads (build order step 36): read-only, always for one tenant.
 * <ul>
 *   <li>{@link #queues}: per server or agent, its tools and skills waiting for review, by how sure the draft is and why
 *       it was drafted, and how many are reviewed for the version they declare now;</li>
 *   <li>{@link #drafts}: one server's or agent's open drafts;</li>
 *   <li>{@link #draft}: one draft with its inputs' roles, the evidence behind it, the questions a person must answer,
 *       the label in force today, and what the tool declares, marked as written by the server and not verified.</li>
 * </ul>
 */
@Service
public class SetupDraftView {

    static final String NOT_VERIFIED = "Written by the server or agent. The gateway hasn't verified it.";
    static final String DRAFTS_DECIDE_NOTHING = "The gateway drafts these from what each tool or skill declares. A "
            + "draft decides nothing: nothing here applies until an admin approves it.";

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<List<Map<String, Object>>> ROWS = new TypeReference<>() {
    };
    private static final TypeReference<List<String>> STRINGS = new TypeReference<>() {
    };

    private final IntentLabelDraftRepository drafts;
    private final IntentCapabilitySnapshotRepository snapshots;
    private final IntentCapabilityDefinitionRepository definitions;
    private final LabelStore labels;

    public SetupDraftView(IntentLabelDraftRepository drafts, IntentCapabilitySnapshotRepository snapshots,
                          IntentCapabilityDefinitionRepository definitions, LabelStore labels) {
        this.drafts = drafts;
        this.snapshots = snapshots;
        this.definitions = definitions;
        this.labels = labels;
    }

    /** The tenant's queues, one per server or agent, in name order. */
    public Map<String, Object> queues(String tenant) {
        Map<String, Map<String, Object>> byOwner = new TreeMap<>();
        Map<String, StoredLabel> reviewedAt = new HashMap<>();
        for (StoredLabel l : labels.all(tenant)) {
            if (l.status() == LabelStatus.APPROVED || l.status() == LabelStatus.STALE) {
                reviewedAt.put(at(l.protocol(), l.owner(), l.label().type().name(), l.key(), l.endpointS256()), l);
            }
        }
        int listed = 0;
        int reviewed = 0;
        int unknownAddress = 0;
        for (IntentCapabilitySnapshotEntity s : snapshots.findByWsTenantNameAndKindInAndStatus(tenant,
                List.of("TOOL", "SKILL"), "ACTIVE")) {
            Map<String, Object> q = owner(byOwner, s.getProtocol(), s.getOwnerName());
            listed++;
            bump(q, "listed");
            if (s.getEndpointS256() == null) {
                unknownAddress++;
                bump(q, "addressUnknown");
                continue;
            }
            StoredLabel l = reviewedAt.get(at(s.getProtocol(), s.getOwnerName(), s.getKind(), s.getUpstreamKey(),
                    s.getEndpointS256()));
            if (l != null && s.getPin() != null && s.getPin().equals(l.pin())) {
                reviewed++;
                bump(q, "reviewed");
            }
        }
        int open = 0;
        for (IntentLabelDraftEntity d : drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN)) {
            Map<String, Object> q = owner(byOwner, d.getProtocol(), d.getOwnerName());
            open++;
            bump(q, "open");
            bumpIn(q, "byConfidence", lower(d.getConfidence()));
            bumpIn(q, "byWhy", why(d.getWhy()));
            if ("HIGH".equals(d.getRiskTier())) {
                bump(q, "highRisk");
            }
            if (d.getQuestionCount() > 0) {
                bump(q, "withQuestions");
            }
        }
        Map<String, Object> totals = new LinkedHashMap<>();
        totals.put("listed", listed);
        totals.put("reviewed", reviewed);
        totals.put("open", open);
        totals.put("addressUnknown", unknownAddress);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("owners", new ArrayList<>(byOwner.values()));
        out.put("totals", totals);
        out.put("note", DRAFTS_DECIDE_NOTHING);
        return out;
    }

    /** One server's or agent's open drafts: the ones with questions first, then the least sure, then by name. */
    public List<Map<String, Object>> drafts(String tenant, String protocol, String owner) {
        List<IntentLabelDraftEntity> rows = new ArrayList<>(drafts.findByWsTenantNameAndStatusAndProtocolAndOwnerName(
                tenant, IntentLabelDraftEntity.OPEN, protocol, owner));
        rows.sort(Comparator.comparing((IntentLabelDraftEntity d) -> d.getQuestionCount() == 0)
                .thenComparing(d -> confidenceRank(d.getConfidence()))
                .thenComparing(IntentLabelDraftEntity::getUpstreamKey));
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentLabelDraftEntity d : rows) {
            out.add(row(d));
        }
        return out;
    }

    /** One draft in full, or empty for a draft of another tenant or none. */
    public Optional<Map<String, Object>> draft(String tenant, UUID id) {
        Optional<IntentLabelDraftEntity> found = drafts.findByIdAndWsTenantName(id, tenant);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        IntentLabelDraftEntity d = found.get();
        Map<String, Object> m = row(d);
        m.put("status", d.getStatus());
        m.put("closedWhy", d.getClosedWhy());
        m.put("closedAt", instant(d.getClosedAt()));
        m.put("roles", read(d.getRolesJson(), ROWS));
        m.put("evidence", read(d.getEvidenceJson(), ROWS));
        m.put("questions", read(d.getQuestionsJson(), STRINGS));
        m.put("referenceSource", d.getReferenceSource() == null ? null : LabelPack.displayName(d.getReferenceSource()));
        m.put("drafterVersion", d.getDrafterVersion());
        m.put("item", d.getSnapshotId().toString());
        // The label in force at this address today, read now: it keeps deciding until an admin approves a draft.
        StoredLabel inForce = d.getLabelId() == null ? null : labels.find(tenant, d.getLabelId()).orElse(null);
        Map<String, Object> current = inForce == null ? null : label(inForce);
        m.put("current", current);
        // Where approving the draft as it stands would loosen the checks the label in force makes: a call it stops or
        // asks about could pass. Empty when nothing would loosen, or with no label in force.
        m.put("looser", inForce == null || inForce.label() == null ? List.of()
                : LabelStrictness.looser(inForce.label(), inForce.riskTier(), asDraft(d)));
        // For a changed tool, the side-by-side of what it declared when its label was approved and what it declares.
        m.put("compareLabel", "CHANGED".equals(d.getWhy()) && current != null ? d.getLabelId().toString() : null);
        Map<String, Object> declared = new LinkedHashMap<>();
        declared.put("text", declaredText(d));
        declared.put("verified", false);
        declared.put("note", NOT_VERIFIED);
        m.put("declared", declared);
        m.put("note", DRAFTS_DECIDE_NOTHING);
        return Optional.of(m);
    }

    private String declaredText(IntentLabelDraftEntity d) {
        for (IntentCapabilityDefinitionEntity def : definitions.findBySnapshotIdOrderByFirstSeenAtAsc(
                d.getSnapshotId())) {
            if (d.getPin().equals(def.getPin())) {
                try {
                    JsonNode node = JSON.readTree(def.getDefinitionText());
                    return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(node);
                } catch (Exception e) {
                    return def.getDefinitionText();
                }
            }
        }
        return null;
    }

    private static Map<String, Object> row(IntentLabelDraftEntity d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.getId().toString());
        m.put("type", d.getKind());
        m.put("protocol", d.getProtocol());
        m.put("server", d.getOwnerName());
        m.put("name", d.getUpstreamKey());
        m.put("publicName", d.getPublishedName());
        m.put("why", why(d.getWhy()));
        m.put("effect", lower(d.getEffect()));
        m.put("targetArg", d.getTargetArg());
        m.put("targetIsList", d.isTargetIsList());
        m.put("actionArg", d.getActionArg());
        m.put("quantityArg", d.getQuantityArg());
        m.put("recipientArg", d.getRecipientArg());
        m.put("outsideContent", d.isOutsideContent());
        m.put("riskTier", lower(d.getRiskTier()));
        m.put("flags", d.getFlags() == null ? List.of() : List.of(d.getFlags().toLowerCase(Locale.ROOT).split(",")));
        m.put("confidence", lower(d.getConfidence()));
        m.put("questionCount", d.getQuestionCount());
        m.put("origin", d.getEndpointOrigin());
        m.put("version", d.getPin().substring(0, Math.min(12, d.getPin().length())));
        m.put("labelId", d.getLabelId() == null ? null : d.getLabelId().toString());
        m.put("labelVersion", d.getLabelVersion());
        m.put("draftedAt", instant(d.getCreatedAt()));
        return m;
    }

    private static Map<String, Object> label(StoredLabel s) {
        ToolLabel l = s.label();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.id().toString());
        m.put("status", s.status().name());
        m.put("version", s.version());
        m.put("effect", l.effect() == null ? null : l.effect().name().toLowerCase(Locale.ROOT));
        m.put("targetArg", l.targetArg());
        m.put("targetIsList", l.targetIsList());
        m.put("actionArg", l.sideArg());
        m.put("quantityArg", l.quantityArg());
        m.put("recipientArg", l.recipientArg());
        m.put("outsideContent", l.outsideContent());
        m.put("riskTier", s.riskTier() == null ? null : s.riskTier().name().toLowerCase(Locale.ROOT));
        m.put("source", LabelPack.displayName(s.source()));
        m.put("approvedBy", s.approvedBy());
        m.put("approvedAt", s.approvedAt() == null ? null : s.approvedAt().toString());
        return m;
    }

    private static Map<String, Object> owner(Map<String, Map<String, Object>> byOwner, String protocol, String name) {
        return byOwner.computeIfAbsent(name + '\u0000' + protocol, k -> {
            Map<String, Object> q = new LinkedHashMap<>();
            q.put("protocol", protocol);
            q.put("server", name);
            q.put("listed", 0);
            q.put("reviewed", 0);
            q.put("open", 0);
            q.put("addressUnknown", 0);
            q.put("highRisk", 0);
            q.put("withQuestions", 0);
            Map<String, Object> conf = new LinkedHashMap<>();
            conf.put("high", 0);
            conf.put("medium", 0);
            conf.put("low", 0);
            q.put("byConfidence", conf);
            Map<String, Object> why = new LinkedHashMap<>();
            why.put("new", 0);
            why.put("changed", 0);
            why.put("notReviewed", 0);
            q.put("byWhy", why);
            return q;
        });
    }

    private static void bump(Map<String, Object> m, String key) {
        m.merge(key, 1, (a, b) -> (Integer) a + (Integer) b);
    }

    @SuppressWarnings("unchecked")
    private static void bumpIn(Map<String, Object> m, String key, String inner) {
        if (inner != null) {
            bump((Map<String, Object>) m.get(key), inner);
        }
    }

    static String why(String code) {
        if (code == null) {
            return null;
        }
        return switch (code) {
            case "NEW" -> "new";
            case "CHANGED" -> "changed";
            default -> "notReviewed";
        };
    }

    private static int confidenceRank(String c) {
        return "LOW".equals(c) ? 0 : "MEDIUM".equals(c) ? 1 : 2;
    }

    private static String lower(String s) {
        return s == null ? null : s.toLowerCase(Locale.ROOT);
    }

    private static <T> T read(String json, TypeReference<T> type) {
        try {
            return json == null ? null : JSON.readValue(json, type);
        } catch (Exception e) {
            return null;
        }
    }

    private static String at(String protocol, String owner, String kind, String key, String endpointS256) {
        return protocol + '\u0000' + owner + '\u0000' + kind + '\u0000' + key + '\u0000' + endpointS256;
    }

    /** A stored time (kept in UTC) as an instant with its zone, so a browser shows it in the reader's own time. */
    static String instant(java.time.LocalDateTime utc) {
        return utc == null ? null : utc.toInstant(java.time.ZoneOffset.UTC).toString();
    }

    /** A kept draft's label fields, as the strictness check reads them. */
    static LabelDraft asDraft(IntentLabelDraftEntity d) {
        return new LabelDraft(d.getEffect() == null ? null : ToolEffect.valueOf(d.getEffect()), d.getTargetArg(),
                d.isTargetIsList(), d.getActionArg(), d.getQuantityArg(), d.getRecipientArg(), d.isOutsideContent(),
                d.getRiskTier() == null ? null : LabelRiskTier.valueOf(d.getRiskTier()), null, null, null, null, null,
                null);
    }
}
