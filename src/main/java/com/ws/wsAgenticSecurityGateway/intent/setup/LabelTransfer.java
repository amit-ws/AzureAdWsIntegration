package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.exc.InvalidFormatException;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Moves reviewed labels from one gateway to another (build order step 38).
 * <ul>
 *   <li>Export writes the tenant's labels in force as a setup file, in the config pack format, so a file another admin
 *   reviewed can be read like a config pack. A label an admin marked low risk goes out as medium (a file can't mark a
 *   change or a handover low; only an admin can), and the file says so. An admin can export only the labels they
 *   choose, under a setup name and version (build order step 43), so a setup made on the page, such as the finance
 *   reference pack, ships as that file: one path for reference and customer setups.</li>
 *   <li>Import reads such a file and writes each label as a draft for review on the Intent setup page, never as a label
 *   in force. It's read like a config pack's label for that exact version: the tool's own signals still count, the
 *   stricter wins, and the draft asks where they disagree. A loosening imported this way still needs a reason, and a
 *   second admin where the tool moves money, sends or changes privileges.</li>
 * </ul>
 */
@Slf4j
@Service
public class LabelTransfer {

    /** The largest setup file the gateway reads, and the most labels in one. */
    public static final int MAX_BYTES = 1024 * 1024;
    public static final int MAX_LABELS = 2000;
    /** The highest version a setup can be given (build order step 43). */
    static final int MAX_VERSION = 1_000_000;

    /** The pack id an exported file carries. */
    static final String EXPORT_PACK = "setup-export";

    public static final String EMPTY = "Choose a setup file to import.";
    public static final String TOO_BIG = "The file is too big: a setup file is at most 1 MB.";
    public static final String TOO_MANY = "The file has too many labels: a setup file holds at most " + MAX_LABELS + ".";
    public static final String UNREADABLE = "The file isn't a setup file the gateway can read.";
    public static final String NOTHING_TO_EXPORT = "There are no approved labels to export yet.";
    public static final String NONE_CHOSEN = "None of the labels chosen decides here now. Reload the page and choose "
            + "again.";
    public static final String CHOOSE_LABELS = "Choose the labels to export, at most " + MAX_LABELS + ".";
    public static final String BAD_NAME = "Name the setup with up to 40 lowercase letters, digits and dashes, starting "
            + "with a letter.";
    public static final String BAD_VERSION = "Give the setup a version from 1 to " + MAX_VERSION + ".";

    /** A setup's name in a file (build order step 43): lowercase letters, digits and dashes, starting with a letter. */
    static final Pattern NAME = Pattern.compile("[a-z][a-z0-9-]{0,39}");

    /**
     * An export of chosen labels under a setup name and version (build order step 43).
     *
     * @param name    the setup's name, which the file carries as its pack's id
     * @param version the setup's version, which the file carries as its pack's version
     * @param labels  the labels to export, by id
     */
    public record ExportRequest(String name, Integer version, List<String> labels) {
    }

    /** Why an export of chosen labels can't be written as asked, in plain words; null when it can. */
    public static String refusal(ExportRequest r) {
        if (r == null || r.labels() == null || r.labels().isEmpty() || r.labels().size() > MAX_LABELS) {
            return CHOOSE_LABELS;
        }
        if (r.name() == null || !NAME.matcher(r.name()).matches()) {
            return BAD_NAME;
        }
        if (r.version() == null || r.version() < 1 || r.version() > MAX_VERSION) {
            return BAD_VERSION;
        }
        for (String id : r.labels()) {
            try {
                UUID.fromString(id);
            } catch (RuntimeException e) {
                return CHOOSE_LABELS;
            }
        }
        return null;
    }

    private static final ObjectMapper OUT = JsonMapper.builder()
            .serializationInclusion(JsonInclude.Include.NON_NULL)
            .enable(SerializationFeature.INDENT_OUTPUT)
            .build();

    private final LabelStore labels;
    private final SetupService setup;
    private final IntentPendingChangeRepository changes;

    public LabelTransfer(LabelStore labels, SetupService setup, IntentPendingChangeRepository changes) {
        this.labels = labels;
        this.setup = setup;
        this.changes = changes;
    }

    /**
     * An exported setup file and what went into it: the labels written, those raised from low to medium, and those
     * left out (an older label of a tool also labelled at another address, or one the file format can't carry).
     */
    public record Export(String fileName, byte[] body, int written, int raised, int leftOut) {
    }

    /** The tenant's labels in force as a setup file, or null when there is none to export. */
    public Export export(String tenant, Instant now) {
        return export(tenant, EXPORT_PACK, 1, null, now);
    }

    /**
     * The chosen labels in force as the file of a named setup (build order step 43), or null when none of them decides
     * here now. A chosen label that no longer decides here is left out and counted as such. The request must have
     * passed {@link #refusal}.
     */
    public Export export(String tenant, ExportRequest request, Instant now) {
        Set<UUID> only = new java.util.HashSet<>();
        for (String id : request.labels()) {
            only.add(UUID.fromString(id));
        }
        return export(tenant, request.name(), request.version(), only, now);
    }

    private Export export(String tenant, String name, int version, Set<UUID> only, Instant now) {
        List<StoredLabel> inForce = new ArrayList<>();
        int found = 0;
        for (IntentLabelEntity e : labels.rows(tenant)) {
            if (only != null && !only.contains(e.getId())) {
                continue;
            }
            if (LabelStatus.APPROVED.name().equals(e.getStatus()) || LabelStatus.STALE.name().equals(e.getStatus())) {
                found++;
                StoredLabel s = LabelStore.stored(e);
                if (s != null && s.label() != null) {
                    inForce.add(s);
                }
            }
        }
        // One label per tool or skill: a file names a tool by its server or agent and name, not by its address. The
        // label approved more recently wins, an approved one before a stale one.
        inForce.sort(Comparator.comparing((StoredLabel s) -> s.status() == LabelStatus.APPROVED ? 0 : 1)
                .thenComparing(s -> s.approvedAt() == null ? Instant.EPOCH : s.approvedAt(), Comparator.reverseOrder())
                .thenComparing(s -> s.id().toString()));
        Map<String, LabelPack.RawLabel> byTool = new LinkedHashMap<>();
        int raised = 0;
        int leftOut = 0;
        for (StoredLabel s : inForce) {
            String key = s.label().type() + "\u0000" + s.protocol() + "\u0000" + s.owner() + "\u0000" + s.key();
            if (byTool.containsKey(key)) {
                leftOut++;
                continue;
            }
            // A file can't mark a change or a handover low (only an admin can): it carries medium.
            boolean low = (s.label().effect() == ToolEffect.WRITE || s.label().effect() == ToolEffect.HANDOVER)
                    && s.riskTier() == LabelRiskTier.LOW;
            LabelPack.RawLabel raw = raw(s, low ? LabelRiskTier.MEDIUM : s.riskTier());
            if (!LabelPack.check(raw).isEmpty()) {
                leftOut++;
                continue;
            }
            if (low) {
                raised++;
            }
            byTool.put(key, raw);
        }
        if (only != null) {
            leftOut += only.size() - found; // chosen, but no longer deciding here
        }
        if (byTool.isEmpty()) {
            return null;
        }
        List<LabelPack.RawLabel> out = new ArrayList<>(byTool.values());
        out.sort(Comparator.comparing((LabelPack.RawLabel r) -> r.owner()).thenComparing(LabelPack.RawLabel::type)
                .thenComparing(LabelPack.RawLabel::key));
        String day = now.atOffset(ZoneOffset.UTC).toLocalDate().toString();
        LabelPack.RawFile file = new LabelPack.RawFile(LabelPack.FORMAT_VERSION, name, version,
                about(name, version, day, out.size(), raised, leftOut, only != null), out);
        byte[] body;
        try {
            body = (OUT.writeValueAsString(file) + "\n").getBytes(StandardCharsets.UTF_8);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("The setup file couldn't be written", e);
        }
        log.info("An admin exported {} labels ({} raised to medium, {} left out){}", out.size(), raised, leftOut,
                EXPORT_PACK.equals(name) ? "" : " as the setup '" + name + "', version " + version);
        String fileName = EXPORT_PACK.equals(name) ? "gateway-labels-" + day + ".json"
                : name + "-setup-v" + version + ".json";
        return new Export(fileName, body, out.size(), raised, leftOut);
    }

    private static LabelPack.RawLabel raw(StoredLabel s, LabelRiskTier tier) {
        ToolLabel l = s.label();
        return new LabelPack.RawLabel(l.type(), s.protocol(), s.owner(), s.key(), l.name(), s.pinFormat(), s.pin(),
                l.effect(), l.targetArg(), l.targetIsList() ? Boolean.TRUE : null, l.sideArg(), l.quantityArg(),
                l.recipientArg(), l.outsideContent(), tier, l.note(), l.inputs().isEmpty() ? null : l.inputs(),
                l.pinned().isEmpty() ? null : l.pinned(), l.scopes().isEmpty() ? null : l.scopes());
    }

    static String about(String day, int written, int raised, int leftOut) {
        return about(EXPORT_PACK, 1, day, written, raised, leftOut, false);
    }

    static String about(String name, int version, String day, int written, int raised, int leftOut,
                        boolean chosen) {
        StringBuilder b = new StringBuilder();
        if (!EXPORT_PACK.equals(name)) {
            b.append("The ").append(name).append(" setup, version ").append(version).append(", reviewed on the Intent ")
                    .append("setup page. ");
        }
        b.append("Tool and skill labels exported from the gateway on ").append(day)
                .append(": ").append(written).append(written == 1 ? " label." : " labels.")
                .append(" Importing the file drafts each one for review; nothing changes until an admin approves it.");
        if (raised > 0) {
            b.append(' ').append(raised).append(raised == 1 ? " label" : " labels").append(" an admin marked low risk")
                    .append(raised == 1 ? " comes" : " come").append(" in as medium: a file can't mark a change or a handover low.");
        }
        if (leftOut > 0) {
            b.append(' ').append(leftOut).append(leftOut == 1 ? " label was" : " labels were")
                    .append(" left out: an older label of a tool also labelled at another address")
                    .append(chosen ? ", one this file can't carry, or one chosen that no longer decides."
                            : ", or one this file can't carry.");
        }
        return b.toString();
    }

    /** What an import did: refused with why, or each label's outcome with the counts by outcome. */
    public record Imported(String refusal, Map<String, Object> body) {
    }

    /**
     * Reads a setup file and drafts its labels for review. Refuses a file that is empty, too big, unreadable or wrong
     * anywhere (listing every problem), or holds too many labels; nothing is drafted then.
     */
    public Imported importFile(String tenant, byte[] body, Instant now) {
        if (body == null || body.length == 0) {
            return new Imported(EMPTY, null);
        }
        if (body.length > MAX_BYTES) {
            return new Imported(TOO_BIG, null);
        }
        LabelPack pack;
        try {
            pack = LabelPack.parse(new ByteArrayInputStream(body), "file");
        } catch (IllegalStateException e) {
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("problems", e.getCause() != null ? List.of(readingProblem(e.getCause()))
                    : problems(e.getMessage()));
            return new Imported(UNREADABLE, details);
        }
        if (pack.labels().size() > MAX_LABELS) {
            return new Imported(TOO_MANY, null);
        }
        String source = SetupService.IMPORT_SOURCE + fingerprint(body);
        List<SetupService.ImportOutcome> outcomes = setup.importDrafts(tenant, pack, source,
                draftId -> changes.findFirstByWsTenantNameAndKindAndSubjectIdAndStatus(tenant,
                        IntentPendingChangeEntity.LABEL_LOOSEN, draftId, IntentPendingChangeEntity.WAITING)
                        .isPresent(), now);
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (SetupService.ImportOutcome o : outcomes) {
            counts.merge(o.outcome(), 1, Integer::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("labels", pack.labels().size());
        out.put("drafted", counts.getOrDefault(SetupService.DRAFTED, 0));
        out.put("counts", counts);
        out.put("outcomes", outcomes);
        log.info("An admin imported a setup file of {} labels: {}", pack.labels().size(), counts);
        return new Imported(null, out);
    }

    /** The problems a setup file was refused for, one per line, as the pack reader listed them. */
    static List<String> problems(String message) {
        List<String> out = new ArrayList<>();
        if (message == null) {
            return out;
        }
        for (String line : message.split("\n")) {
            String l = line.strip();
            if (l.startsWith("- ")) {
                out.add(l.substring(2));
            }
        }
        if (out.isEmpty()) {
            out.add("the file is empty");
        }
        return out.size() > 50 ? List.copyOf(out.subList(0, 50)) : out;
    }

    /** Why the file couldn't be read at all, in the file's own terms (never the reader's internals). */
    static String readingProblem(Throwable cause) {
        if (cause instanceof UnrecognizedPropertyException u) {
            return "\"" + plain(u.getPropertyName()) + "\" isn't a field of a setup file" + at(u, true);
        }
        if (cause instanceof InvalidFormatException f) {
            return "the value " + value(f.getValue()) + " isn't allowed" + at(f, false);
        }
        if (cause instanceof MismatchedInputException m) {
            return m.getPath().isEmpty() ? "it isn't a setup file: the file must be one JSON object, with nothing after it"
                    : "a value has the wrong kind" + at(m, false);
        }
        if (cause instanceof JsonParseException j) {
            String what = j.getOriginalMessage() != null && j.getOriginalMessage().startsWith("Duplicate field")
                    ? "a field appears twice" : "it isn't valid JSON";
            return what + (j.getLocation() == null ? "" : " (line " + j.getLocation().getLineNr() + ")");
        }
        return "it can't be read as a setup file";
    }

    /** Where in the file a problem is, as "labels #3, effect"; without the field itself when it is the problem. */
    private static String at(JsonMappingException e, boolean withoutLast) {
        List<String> parts = new ArrayList<>();
        List<JsonMappingException.Reference> path = e.getPath();
        for (JsonMappingException.Reference r : withoutLast && !path.isEmpty() ? path.subList(0, path.size() - 1)
                : path) {
            if (r.getFieldName() != null) {
                parts.add(plain(r.getFieldName()));
            } else if (r.getIndex() >= 0 && !parts.isEmpty()) {
                parts.set(parts.size() - 1, parts.get(parts.size() - 1) + " #" + (r.getIndex() + 1));
            }
        }
        return parts.isEmpty() ? "" : " (at " + String.join(", ", parts) + ")";
    }

    private static String value(Object v) {
        return v instanceof String t ? "\"" + plain(t) + "\"" : String.valueOf(v);
    }

    /** Text from the file, kept short and to plain visible characters. */
    private static String plain(String t) {
        if (t == null) {
            return "";
        }
        String s = t.codePoints().filter(c -> !Character.isISOControl(c))
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
        return s.length() > 60 ? s.substring(0, 60) + "..." : s;
    }

    /** A short fingerprint of the file, to tell drafts from one file apart from drafts from another. */
    static String fingerprint(byte[] body) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body)).substring(0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
