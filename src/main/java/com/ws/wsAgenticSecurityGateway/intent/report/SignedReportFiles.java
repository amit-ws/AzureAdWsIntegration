package com.ws.wsAgenticSecurityGateway.intent.report;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.ws.wsAgenticSecurityGateway.audit.evidence.EvidenceKeyService;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordChain;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Saved run report files, signed and checked (engine plan, build order step 57; NIST AU-10). A saved file carries the
 * point the tenant's record chain had reached when it was saved ({@code records}: the entry and its seal) and the
 * gateway's signature ({@code signature}): a detached JSON Web Signature (RFC 7515, appendix F), ES256 with the
 * tenant's report-signing key, over the canonical bytes of the whole file without the signature (keys sorted at every
 * level, no whitespace; see {@link CanonicalJson}). The file is sent in that canonical form too.
 *
 * <p>A check reads the file, takes the signature out, makes the canonical bytes again and checks the signature with the
 * tenant's public keys, then checks the record chain still has the point the file was saved at, unchanged.
 */
@Component
public class SignedReportFiles {

    /** The file's member holding the signature. */
    public static final String SIGNATURE = "signature";
    /** The file's member holding where the record chain was when it was saved. */
    public static final String RECORDS = "records";
    /** The most a file to check may hold. */
    public static final int MAX_FILE_BYTES = 16 * 1024 * 1024;

    /** Reads and writes files as plain JSON; a file with a key given twice isn't read (it could be read two ways). */
    private static final ObjectMapper PLAIN = JsonMapper.builder()
            .addModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .enable(com.fasterxml.jackson.core.StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    /** A signed file: its bytes, the key that signed it, and whether the tenant's first key was made for it. */
    public record Saved(byte[] bytes, String keyId, boolean madeKey) {
    }

    /** What the file's signature says. */
    public enum FileVerdict {
        /** Exactly as the gateway saved it. */
        AS_SAVED,
        /** Changed after it was saved. */
        CHANGED,
        /** Signed with a key this tenant doesn't have. */
        OTHER_KEY,
        /** No gateway signature. */
        UNSIGNED,
        /** Not a saved run report. */
        NOT_A_REPORT
    }

    /** What the record chain says about the point the file was saved at. */
    public enum RecordsVerdict {
        /** The chain still has that point, unchanged. */
        UNCHANGED,
        /** The chain's entry at that point was changed. */
        CHANGED,
        /** The chain no longer has that point. */
        REMOVED,
        /** The file names no point (the chain hadn't started when it was saved), or wasn't checked. */
        NOT_NAMED
    }

    /** A check's result: both verdicts, what the file says about itself, and plain words. */
    public record Check(FileVerdict file, RecordsVerdict records, String keyId, UUID run, String savedAt,
                        String savedBy, Long entry, String words) {

        /** True when the file is as saved and the records it names are unchanged (or it names none). */
        public boolean ok() {
            return file == FileVerdict.AS_SAVED
                    && (records == RecordsVerdict.UNCHANGED || records == RecordsVerdict.NOT_NAMED);
        }
    }

    private final EvidenceKeyService keys;
    private final RecordChain chain;

    public SignedReportFiles(EvidenceKeyService keys, RecordChain chain) {
        this.keys = keys;
        this.chain = chain;
    }

    /** The file, with the chain's point and the gateway's signature, as the bytes to send. */
    public Saved sign(String tenant, Map<String, Object> file, String by) {
        Map<String, Object> plain = plain(file);
        plain.remove(SIGNATURE);
        plain.remove(RECORDS);
        // The chain's last entry as stored (not its end marker, which could have been changed): the file names it
        // and its seal, so a later check finds out whether the chain still reaches it, unchanged.
        chain.lastLink(RecordChain.chainOf(tenant)).ifPresent(last -> {
            Map<String, Object> point = new LinkedHashMap<>();
            point.put("entry", last.seq());
            point.put("seal", last.mac());
            plain.put(RECORDS, point);
        });
        EvidenceKeyService.Signed signed = keys.sign(tenant, CanonicalJson.bytes(plain), by);
        Map<String, Object> signature = new LinkedHashMap<>();
        signature.put("alg", signed.signature().alg());
        signature.put("kid", signed.signature().kid());
        signature.put("value", signed.signature().value());
        plain.put(SIGNATURE, signature);
        return new Saved(CanonicalJson.bytes(plain), signed.signature().kid(), signed.madeKey());
    }

    /** Checks a file against the tenant's keys and record chain. */
    public Check check(String tenant, byte[] bytes) {
        Map<String, Object> file;
        try {
            file = PLAIN.readValue(bytes, new TypeReference<LinkedHashMap<String, Object>>() {
            });
        } catch (IOException | RuntimeException e) {
            return new Check(FileVerdict.NOT_A_REPORT, RecordsVerdict.NOT_NAMED, null, null, null, null, null,
                    "This isn't a saved run report file: it can't be read.");
        }
        if (file == null || !RunReportService.FORMAT.equals(file.get("format"))) {
            return new Check(FileVerdict.NOT_A_REPORT, RecordsVerdict.NOT_NAMED, null, null, null, null, null,
                    "This isn't a saved run report file.");
        }
        Map<?, ?> saved = file.get("saved") instanceof Map<?, ?> m ? m : Map.of();
        UUID run = uuid(saved.get("run"));
        String savedAt = text(saved.get("savedAt"));
        String savedBy = text(saved.get("savedBy"));
        Object sig = file.remove(SIGNATURE);
        if (!(sig instanceof Map<?, ?> s)) {
            return new Check(FileVerdict.UNSIGNED, RecordsVerdict.NOT_NAMED, null, run, savedAt, savedBy, null,
                    "This file has no gateway signature: it was saved before reports were signed, or its signature "
                            + "was taken out. Its contents can't be vouched for.");
        }
        EvidenceKeyService.Signature signature = new EvidenceKeyService.Signature(text(s.get("alg")),
                text(s.get("kid")), text(s.get("value")));
        EvidenceKeyService.Verdict v = keys.verify(tenant, CanonicalJson.bytes(file), signature);
        Long entry = file.get(RECORDS) instanceof Map<?, ?> r && r.get("entry") instanceof Number n
                ? n.longValue() : null;
        String seal = file.get(RECORDS) instanceof Map<?, ?> r2 ? text(r2.get("seal")) : null;
        switch (v) {
            case MALFORMED -> {
                return new Check(FileVerdict.UNSIGNED, RecordsVerdict.NOT_NAMED, signature.kid(), run, savedAt,
                        savedBy, entry, "This file's signature isn't one the gateway makes: its contents can't be "
                        + "vouched for.");
            }
            case UNTRUSTED_KEY -> {
                return new Check(FileVerdict.OTHER_KEY, RecordsVerdict.NOT_NAMED, signature.kid(), run, savedAt,
                        savedBy, entry, "This file names a signing key the gateway didn't make (the key was added "
                        + "outside the gateway): its contents can't be vouched for.");
            }
            case UNKNOWN_KEY -> {
                return new Check(FileVerdict.OTHER_KEY, RecordsVerdict.NOT_NAMED, signature.kid(), run, savedAt,
                        savedBy, entry, "This file wasn't signed with this tenant's keys: it was saved by another "
                        + "tenant or gateway, or its signature was changed.");
            }
            case CHANGED -> {
                return new Check(FileVerdict.CHANGED, RecordsVerdict.NOT_NAMED, signature.kid(), run, savedAt,
                        savedBy, entry, "This file was changed after the gateway saved it: its contents no longer "
                        + "match its signature.");
            }
            default -> {
                // signed as saved: go on to the records it was made from
            }
        }
        String when = savedAt != null ? " on " + savedAt : "";
        if (entry == null) {
            return new Check(FileVerdict.AS_SAVED, RecordsVerdict.NOT_NAMED, signature.kid(), run, savedAt, savedBy,
                    null, "This file is exactly as the gateway saved it" + when + " (signed with key "
                    + signature.kid() + ").");
        }
        Optional<RecordChain.Link> at = chain.link(RecordChain.chainOf(tenant), entry);
        if (at.isEmpty()) {
            return new Check(FileVerdict.AS_SAVED, RecordsVerdict.REMOVED, signature.kid(), run, savedAt, savedBy,
                    entry, "This file is exactly as the gateway saved it" + when + ", but the records it was made "
                    + "from are no longer all on record: the chain no longer reaches the point it was saved at. Run "
                    + "Check records.");
        }
        if (seal == null || !seal.equals(at.get().mac())) {
            return new Check(FileVerdict.AS_SAVED, RecordsVerdict.CHANGED, signature.kid(), run, savedAt, savedBy,
                    entry, "This file is exactly as the gateway saved it" + when + ", but the records it was made "
                    + "from were changed since: the chain at the point it was saved at is different. Run Check "
                    + "records.");
        }
        return new Check(FileVerdict.AS_SAVED, RecordsVerdict.UNCHANGED, signature.kid(), run, savedAt, savedBy,
                entry, "This file is exactly as the gateway saved it" + when + " (signed with key "
                + signature.kid() + "), and the record chain still holds the point it was saved at, unchanged.");
    }

    /** The file as plain maps, lists, text, numbers and booleans, as it reads back from JSON. */
    static Map<String, Object> plain(Map<String, Object> file) {
        try {
            return PLAIN.readValue(PLAIN.writeValueAsBytes(file), new TypeReference<LinkedHashMap<String, Object>>() {
            });
        } catch (IOException e) {
            throw new IllegalArgumentException("The report can't be written as a file", e);
        }
    }

    private static String text(Object o) {
        return o instanceof String s ? s : null;
    }

    private static UUID uuid(Object o) {
        try {
            return o instanceof String s ? UUID.fromString(s) : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
