package com.ws.wsAgenticSecurityGateway.intent.binding;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TextForms;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskKeyIds;
import com.ws.wsAgenticSecurityGateway.intent.setup.FieldMarks;
import com.ws.wsAgenticSecurityGateway.intent.setup.RelationDrafter;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Record numbers bound to trusted system data (engine plan, build order step 97; basis: object-level authorisation,
 * OWASP API1). A read whose target traces to the request, whose other inputs its label fixes (pinned or ignorable: no
 * search, scope or page size of the agent's choosing) and whose answer matched the shape its tool declares binds to the
 * request each value of the door's kinds for what a request is about and who a step goes to that came back in a field
 * two admins marked as written by the system. A later step may act on a bound value as the request's own. Every other
 * such value the answer brought back is only seen, with why: a field the customer writes never picks what a step acts
 * on or who it goes to.
 *
 * <p>The checks: the ownership join (a record naming two or more record numbers must name one the read acted on),
 * duplicates (a value in more than one record binds to none), and, when a step acts on a bound value, the record's
 * amount and currency (see {@link View#record}). Each value joins the request's keyed chain ({@link BindingChain})
 * under the request's row lock. A read nobody's request traces to, a read of no value, and gateway-run reads bind
 * nothing here.
 *
 * <p>Since build order step 113 a bound value also keeps which values the person typed it traces to (its roots): the
 * ones the read acted on, or the ones those trace to themselves, so a chain of reads always ends at typed words. A
 * step on a bound value stands for its roots: it is for the part of the request that names one of them, and a root
 * typed only in an earlier message makes the value an earlier one too.
 */
@Service
public class Bindings {

    private static final Logger log = LoggerFactory.getLogger(Bindings.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, String>> TEXTS = new TypeReference<>() {
    };
    private static final String SCHEMA = "ws_agentic_security";
    private static final Pattern CORRELATION = Pattern.compile("[A-Za-z0-9_-]{1,64}");

    /** The most values one request's chain keeps; past it an answer's values aren't recorded, so none binds. */
    static final int MOST_PER_REQUEST = 200;
    /** The most values one answer adds to the chain. */
    static final int MOST_PER_ANSWER = 40;
    /** The most records of one list of an answer read. */
    static final int MOST_RECORDS = 50;
    /** The longest value read from an answer; a longer one is no record number or address. */
    static final int VALUE_MOST = 256;
    /** The most fields of a record kept for the checks, and the most characters they take together. */
    static final int RECORD_FIELDS_MOST = 24;
    static final int RECORD_TEXT_MOST = 1500;
    /** The most typed values one bound value is kept as tracing to (build order step 113). */
    static final int ROOTS_MOST = 10;

    /** Why a value an answer brought back isn't bound to the request. */
    public enum NotBound {
        /** Its field isn't marked as written by the system, for the shape the tool declares now. */
        CUSTOMER_WRITTEN,
        /** The read acted on no value of the request. */
        NO_TRACE,
        /** The read's other inputs weren't fixed by its label, so the agent could choose what came back. */
        NOT_FIXED,
        /**
         * Its record names other record numbers, none of them a value the read acted on; or the read acted on values
         * that trace to different ones the person typed, and the record doesn't say which it belongs to.
         */
        OWNER,
        /** It came back in more than one record. */
        DUPLICATE;

        /** The reason a stored word names, or null for anything else. */
        public static NotBound of(String word) {
            if (word == null) {
                return null;
            }
            for (NotBound n : values()) {
                if (n.name().equals(word)) {
                    return n;
                }
            }
            return null;
        }
    }

    /**
     * One value an answer brought back, as the chain keeps it.
     *
     * @param role         the door's role whose kind it is of ({@link DoorKinds#TARGET} or {@link DoorKinds#RECIPIENT})
     * @param key          the value as its kind compares it
     * @param shown        the value as its kind shows it
     * @param path         the field it came back in
     * @param record       its record's place in the answer's first list (0 for an answer with none)
     * @param why          why it isn't bound, or null when it is
     * @param recordValues for a bound value, the record's plain values in fields the system writes, by field name
     * @param roots        for a bound value, the keys of the values the person typed that it traces to (step 113)
     */
    record Found(String role, String key, String shown, String path, int record, NotBound why,
                 Map<String, String> recordValues, Set<String> roots) {
        boolean bound() {
            return why == null;
        }

        @Override
        public String toString() {
            return "Found[" + role + ", " + path + ", " + (why == null ? "bound" : why) + "]"; // never the value
        }
    }

    private final IntentBindingRepository rows;
    private final SecretCryptoService crypto;
    private final TaskKeyIds tasks;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private volatile FieldMarks marks;

    public Bindings(IntentBindingRepository rows, SecretCryptoService crypto, TaskKeyIds tasks, JdbcTemplate jdbc,
                    PlatformTransactionManager transactions) {
        this.rows = rows;
        this.crypto = crypto;
        this.tasks = tasks;
        this.jdbc = jdbc;
        this.tx = new TransactionTemplate(transactions);
    }

    /** Which fields two admins marked as written by the system. Without them every field counts as the customer's. */
    @Autowired(required = false)
    public void setFieldMarks(FieldMarks fieldMarks) {
        this.marks = fieldMarks;
    }

    // ── Watching a read's answer ─────────────────────────────────────────────────────────────────────────────

    /**
     * Joins what one read's answer brought back to its request's chain: each value of the door's kinds for what a
     * request is about and who a step goes to, bound or only seen. The caller checked that the read is on task in its
     * request and that its answer matched the shape its tool declares. Never throws.
     *
     * @param owner        the server the read went to
     * @param tool         the tool, by the name its server gives it
     * @param correlation  the read's record
     * @param outputSchema the answer shape the answer was checked against, as JSON text
     * @param answer       the answer's structured part
     * @param via          the keys of the request values the read acted on, each with the keys of the values the
     *                     person typed that it traces to: itself, for one they typed (build order step 113)
     * @return how many values joined the chain
     */
    public int observe(String tenant, UUID taskId, String owner, String tool, String correlation, ToolLabel label,
                       Map<String, Object> args, String outputSchema, Map<String, Object> answer, DoorKinds kinds,
                       Map<String, Set<String>> via) {
        if (tenant == null || taskId == null || owner == null || tool == null || label == null || answer == null
                || outputSchema == null) {
            return 0;
        }
        try {
            JsonNode schema = JSON.readTree(outputSchema);
            FieldMarks m = marks;
            Set<String> written = m == null ? Set.of()
                    : m.systemWrittenFields(tenant, owner, tool, FieldMarks.shapeS256(outputSchema));
            List<Found> found = found(schema, answer, kinds, written, via == null ? Map.of() : via, fixed(label, args));
            if (found.isEmpty()) {
                return 0;
            }
            Integer n = tx.execute(s -> append(tenant, taskId, owner, tool, correlation, found));
            return n == null ? 0 : n;
        } catch (JsonProcessingException | RuntimeException e) {
            log.warn("Request {}: what '{}' brought back couldn't join its chain ({}); none of it is bound", taskId,
                    tool, e.getClass().getSimpleName());
            return 0;
        }
    }

    /**
     * Build order step 98: whether what the system wrote in a read's answer ties every record of it to the request:
     * the answer has a field two admins marked as written by the system, for the shape the tool declares now, whose
     * values read as the door's kind for who a step goes to (an address), each such field has one in every record, and
     * {@code ours} accepts every one (the person's own address, or one bound to the request). False whenever it can't
     * be told. Never throws.
     *
     * @param owner the server the read went to
     * @param tool  the tool, by the name its server gives it
     */
    public boolean owned(String tenant, String owner, String tool, String outputSchema, Map<String, Object> answer,
                         DoorKinds kinds, Predicate<String> ours) {
        if (tenant == null || owner == null || tool == null || outputSchema == null || answer == null || ours == null) {
            return false;
        }
        try {
            FieldMarks m = marks;
            Set<String> written = m == null ? Set.of()
                    : m.systemWrittenFields(tenant, owner, tool, FieldMarks.shapeS256(outputSchema));
            return !written.isEmpty() && ownedBy(JSON.readTree(outputSchema), answer, kinds, written, ours);
        } catch (JsonProcessingException | RuntimeException e) {
            log.warn("What '{}' brought back couldn't be checked against its request ({}); it isn't taken as its own",
                    tool, e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * Build order step 115: whether what a tool brings back could be tied to a request at all: two admins marked a
     * field of its answer as written by the system, for the shape it declares now. False when it can't be told.
     */
    public boolean tiesAnswers(String tenant, String owner, String tool) {
        FieldMarks m = marks;
        return m != null && !m.systemWrittenFields(tenant, owner, tool, null).isEmpty();
    }

    /** As {@link #owned}, for an answer already read: pure, for tests. */
    static boolean ownedBy(JsonNode schema, Map<String, Object> answer, DoorKinds kinds, Set<String> written,
                           Predicate<String> ours) {
        RelationDrafter.Fields fields = RelationDrafter.fields(schema);
        ValueKind recipient = kinds == null ? null : kinds.of(DoorKinds.RECIPIENT).orElse(null);
        if (fields == null || answer == null || recipient == null || written == null || ours == null) {
            return false;
        }
        Collection<ValueKind> inForce = kinds.byKey().values();
        boolean any = false;
        for (RelationDrafter.Field f : fields.fields()) {
            RelationDrafter.Match m = written.contains(f.path()) ? RelationDrafter.match(f, inForce) : null;
            if (m == null || !m.kind().key().equals(recipient.key())) {
                continue;
            }
            int records = records(answer, f.path());
            List<Located> values = located(answer, f.path());
            if (records < 1 || values.size() != records) {
                return false; // a record without one, a list too long to read whole, or more than one a record
            }
            for (Located l : values) {
                String key = kinds.key(DoorKinds.RECIPIENT, l.raw());
                if (key == null || !ours.test(key)) {
                    return false;
                }
            }
            any = true;
        }
        return any;
    }

    /**
     * How many records an answer has along a field path: the length of the first list on it, or 1 for a path through
     * no list; -1 when that list is longer than the records read, or the path doesn't reach one.
     */
    static int records(Map<String, Object> answer, String path) {
        Object node = answer;
        for (String seg : path.split("\\.")) {
            if (!(node instanceof Map<?, ?> map)) {
                return -1;
            }
            boolean list = seg.endsWith("[]");
            node = map.get(list ? seg.substring(0, seg.length() - 2) : seg);
            if (list) {
                return node instanceof List<?> items && items.size() <= MOST_RECORDS ? items.size() : -1;
            }
        }
        return 1;
    }

    /**
     * Whether a read's inputs other than what it acts on are fixed by its label: each is pinned to the label's value or
     * changes nothing the read returns. A search, a scope, a page size or an input the label says nothing about lets
     * the agent choose what comes back.
     */
    static boolean fixed(ToolLabel label, Map<String, Object> args) {
        if (label == null) {
            return false;
        }
        if (args == null) {
            return true;
        }
        for (Map.Entry<String, Object> e : args.entrySet()) {
            if (e.getValue() == null) {
                continue;
            }
            LabelRole role = label.role(e.getKey());
            if (role == LabelRole.TARGET || role == LabelRole.IGNORABLE) {
                continue;
            }
            String pin = role == LabelRole.PINNED && label.pinned() != null ? label.pinned().get(e.getKey()) : null;
            Object v = e.getValue();
            if (pin != null && (v instanceof String || v instanceof Number || v instanceof Boolean)
                    && pin.equals(String.valueOf(v))) {
                continue;
            }
            return false;
        }
        return true;
    }

    /** One plain value of an answer: its record (the first list on its path, empty for none), place and text. */
    record Located(String record, int index, String raw) {
    }

    /** The values the answer holds under one field path, each with its record. */
    static List<Located> located(Map<String, Object> answer, String path) {
        List<Located> out = new ArrayList<>();
        if (answer != null && path != null && !path.isEmpty()) {
            walk(answer, path.split("\\."), 0, "", null, 0, out);
        }
        return out;
    }

    private static void walk(Object node, String[] segs, int i, String prefix, String record, int index,
                             List<Located> out) {
        if (out.size() >= MOST_RECORDS * 4) {
            return;
        }
        if (i == segs.length) {
            if (node instanceof String || node instanceof Number || node instanceof Boolean) {
                String raw = String.valueOf(node);
                if (raw.length() <= VALUE_MOST) {
                    out.add(new Located(record == null ? "" : record, record == null ? 0 : index, raw));
                }
            }
            return;
        }
        if (!(node instanceof Map<?, ?> map)) {
            return;
        }
        String seg = segs[i];
        boolean list = seg.endsWith("[]");
        Object child = map.get(list ? seg.substring(0, seg.length() - 2) : seg);
        String here = prefix.isEmpty() ? seg : prefix + "." + seg;
        if (!list) {
            walk(child, segs, i + 1, here, record, index, out);
            return;
        }
        if (child instanceof List<?> items) {
            for (int j = 0; j < items.size() && j < MOST_RECORDS; j++) {
                boolean first = record == null;
                walk(items.get(j), segs, i + 1, here, first ? here : record, first ? j : index, out);
            }
        }
    }

    /** A value of one of the door's kinds that an answer holds, before the chain's checks. */
    private record Candidate(String role, String key, String shown, String path, String record, int index,
                             boolean written) {
        String place() {
            return record + "#" + index;
        }
    }

    /** What one record of an answer holds in fields the system writes: its record numbers, and its other values. */
    private static final class Written {
        private final Set<String> keys = new LinkedHashSet<>();
        private final List<String[]> numbers = new ArrayList<>(); // each number's field name, path and text
        private final Map<String, String> others = new LinkedHashMap<>();
    }

    /**
     * A record's values as the checks read them later, by field name, within the most kept: its amounts and their
     * currency first; then its record numbers, every one or none, so a record that names two of one type never seems to
     * name one; then the rest. The fields outside any list describe the whole answer, so every record has them too.
     */
    private static Map<String, String> kept(Written own, Written whole) {
        Map<String, String> numbers = new LinkedHashMap<>();
        for (Written w : own == whole ? List.of(own) : List.of(own, whole)) {
            for (String[] n : w.numbers) {
                String name = n[0];
                for (int i = 1; numbers.containsKey(name) && !numbers.get(name).equals(n[2]); i++) {
                    name = i == 1 ? n[1] : n[1] + "#" + i; // another field of the same name ("order.id", "customer.id")
                }
                numbers.put(name, n[2]);
            }
        }
        Map<String, String> money = new LinkedHashMap<>();
        Map<String, String> rest = new LinkedHashMap<>();
        for (Written w : List.of(own, whole)) {
            w.others.forEach((name, text) -> {
                if (!numbers.containsKey(name)) {
                    (moneyField(name) ? money : rest).putIfAbsent(name, text);
                }
            });
        }
        Map<String, String> out = new LinkedHashMap<>();
        fit(money, out);
        Map<String, String> named = new LinkedHashMap<>(out);
        if (fit(numbers, named)) {
            out = named;
        }
        fit(rest, out);
        return out;
    }

    /** Adds these values to what is kept of a record, in order, as long as they fit; false when one doesn't. */
    private static boolean fit(Map<String, String> values, Map<String, String> out) {
        int size = 2;
        for (Map.Entry<String, String> e : out.entrySet()) {
            size += e.getKey().length() + e.getValue().length() + 6;
        }
        for (Map.Entry<String, String> e : values.entrySet()) {
            size += e.getKey().length() + e.getValue().length() + 6;
            if (out.size() >= RECORD_FIELDS_MOST || size > RECORD_TEXT_MOST) {
                return false;
            }
            out.put(e.getKey(), e.getValue());
        }
        return true;
    }

    /** Whether a field's name says it holds an amount of money or its currency. */
    private static boolean moneyField(String name) {
        Set<ValueShapes.NameHint> hints = ValueShapes.hints(TextForms.normalise(name));
        return hints.contains(ValueShapes.NameHint.MONEY) || hints.contains(ValueShapes.NameHint.CURRENCY);
    }

    /**
     * What one answer brings back, each value of the door's kinds for what a request is about and who a step goes to,
     * bound or only seen with why; the request's own values are left out. Pure, for tests.
     *
     * @param written the answer's fields two admins marked as written by the system, by path
     * @param via     the keys of the request values the read acted on, each with the typed values it traces to
     * @param fixed   whether the read's other inputs are fixed by its label
     */
    static List<Found> found(JsonNode schema, Map<String, Object> answer, DoorKinds kinds, Set<String> written,
                             Map<String, Set<String>> via, boolean fixed) {
        RelationDrafter.Fields fields = RelationDrafter.fields(schema);
        if (fields == null || answer == null || kinds == null) {
            return List.of();
        }
        ValueKind target = kinds.of(DoorKinds.TARGET).orElse(null);
        ValueKind recipient = kinds.of(DoorKinds.RECIPIENT).orElse(null);
        if (target == null && recipient == null) {
            return List.of();
        }
        Collection<ValueKind> inForce = kinds.byKey().values();
        Map<String, Written> records = new HashMap<>();
        List<Candidate> candidates = new ArrayList<>();
        for (RelationDrafter.Field f : fields.fields()) {
            boolean sw = written.contains(f.path());
            RelationDrafter.Match m = RelationDrafter.match(f, inForce);
            String role = m == null ? null
                    : target != null && m.kind().key().equals(target.key()) ? DoorKinds.TARGET
                    : recipient != null && m.kind().key().equals(recipient.key()) ? DoorKinds.RECIPIENT : null;
            if (!sw && role == null) {
                continue;
            }
            for (Located l : located(answer, f.path())) {
                String key = role == null ? null : kinds.key(role, l.raw());
                if (sw) {
                    Written w = records.computeIfAbsent(l.record() + "#" + l.index(), k -> new Written());
                    if (key != null && DoorKinds.TARGET.equals(role)) {
                        if (w.keys.add(key)) {
                            w.numbers.add(new String[]{f.name(), f.path(), l.raw()});
                        }
                    } else {
                        w.others.putIfAbsent(f.name(), l.raw());
                    }
                }
                if (key != null) {
                    candidates.add(new Candidate(role, key, kinds.shown(role, l.raw()), f.path(), l.record(), l.index(),
                            sw));
                }
            }
        }
        Written whole = records.getOrDefault("#0", new Written());
        Map<String, Set<String>> placesOf = new HashMap<>();
        for (Candidate c : candidates) {
            if (c.written()) {
                placesOf.computeIfAbsent(c.role() + "|" + c.key(), k -> new HashSet<>()).add(c.place());
            }
        }
        List<Found> out = new ArrayList<>();
        Set<String> once = new HashSet<>();
        for (Candidate c : candidates) {
            if (DoorKinds.TARGET.equals(c.role()) && via.containsKey(c.key())) {
                continue; // the request's own value
            }
            Written own = records.getOrDefault(c.place(), whole);
            Set<String> numbers = new LinkedHashSet<>(whole.keys);
            numbers.addAll(own.keys);
            Set<String> roots = rootsOf(via, numbers);
            NotBound why = !c.written() ? NotBound.CUSTOMER_WRITTEN
                    : via.isEmpty() ? NotBound.NO_TRACE
                    : !fixed ? NotBound.NOT_FIXED
                    : numbers.size() > 1 && Collections.disjoint(numbers, via.keySet()) ? NotBound.OWNER
                    : roots.isEmpty() ? NotBound.OWNER
                    : placesOf.get(c.role() + "|" + c.key()).size() > 1 ? NotBound.DUPLICATE
                    : null;
            if (!once.add(c.role() + "|" + c.key() + "|" + why + "|" + c.path())) {
                continue;
            }
            out.add(new Found(c.role(), c.key(), c.shown(), c.path(), c.index(), why,
                    why == null ? kept(own, whole) : Map.of(), why == null ? roots : Set.of()));
            if (out.size() >= MOST_PER_ANSWER) {
                break;
            }
        }
        return out;
    }

    /**
     * Build order step 113: the typed values a record's values trace to. When every value the read acted on traces to
     * the same ones, so does all of its answer; otherwise only a record naming one of the values read says which one
     * it belongs to. None when it can't be told.
     *
     * @param via     the values the read acted on, each with the typed values it traces to
     * @param numbers the record numbers the record names in fields the system writes
     */
    private static Set<String> rootsOf(Map<String, Set<String>> via, Set<String> numbers) {
        Set<Set<String>> each = new HashSet<>(via.values());
        if (each.size() == 1) {
            return each.iterator().next();
        }
        Set<String> own = Set.of();
        for (Map.Entry<String, Set<String>> v : via.entrySet()) {
            if (!numbers.contains(v.getKey()) || v.getValue().equals(own)) {
                continue;
            }
            if (!own.isEmpty()) {
                return Set.of(); // it names two of them
            }
            own = v.getValue();
        }
        return own;
    }

    private int append(String tenant, UUID taskId, String owner, String tool, String correlation, List<Found> found) {
        List<UUID> locked = jdbc.query("select id from " + SCHEMA + ".intent_task where id = ? for update",
                (rs, n) -> rs.getObject("id", UUID.class), taskId);
        if (locked.isEmpty()) {
            return 0;
        }
        String keyId = tasks.keyIdOf(taskId);
        byte[] key = crypto.purposeKey(keyId, BindingChain.PURPOSE);
        List<IntentBindingEntity> chain = rows.findByWsTenantNameAndTaskIdOrderBySeqAsc(tenant, taskId);
        if (BindingChain.intact(key, taskId, chain).size() != chain.size()) {
            log.warn("Request {}: its binding chain doesn't check out, so nothing more joins it", taskId);
            return 0;
        }
        Set<String> have = new HashSet<>();
        for (IntentBindingEntity r : chain) {
            have.add(r.getStatus() + "|" + r.getValueMatch() + "|" + r.getSourceOwner() + "|" + r.getSourceTool()
                    + "|" + r.getSourcePath() + "|" + r.getRootMatches());
        }
        String prev = chain.isEmpty() ? null : chain.get(chain.size() - 1).getLink();
        int seq = chain.size();
        int added = 0;
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
        String corr = correlation != null && CORRELATION.matcher(correlation).matches() ? correlation : null;
        for (Found f : found) {
            if (seq >= MOST_PER_REQUEST) {
                log.warn("Request {}: its binding chain is full; the rest of what '{}' brought back isn't kept",
                        taskId, tool);
                break;
            }
            String match = BindingChain.match(key, taskId, f.role(), f.key());
            String status = f.bound() ? IntentBindingEntity.BOUND : IntentBindingEntity.SEEN;
            // The same value through another value the person typed is another trace (build order step 113).
            String roots = f.roots().isEmpty() ? null : f.roots().stream().limit(ROOTS_MOST)
                    .map(root -> BindingChain.match(key, taskId, DoorKinds.TARGET, root)).sorted()
                    .collect(Collectors.joining(" "));
            if (!have.add(status + "|" + match + "|" + owner + "|" + tool + "|" + f.path() + "|" + roots)) {
                continue;
            }
            IntentBindingEntity r = IntentBindingEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant)
                    .taskId(taskId).seq(++seq).status(status).why(f.why() == null ? null : f.why().name())
                    .role(f.role()).valueMatch(match).valueText(crypto.encryptWith(keyId, tenant, f.shown()))
                    .sourceCorrelation(corr).sourceOwner(owner).sourceTool(tool).sourcePath(f.path())
                    .recordIndex(f.record()).recordText(sealRecord(keyId, tenant, f.recordValues()))
                    .rootMatches(roots).createdAt(now).build();
            r.setLink(BindingChain.link(key, r, prev));
            rows.save(r);
            prev = r.getLink();
            added++;
        }
        return added;
    }

    private String sealRecord(String keyId, String tenant, Map<String, String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        try {
            return crypto.encryptWith(keyId, tenant, JSON.writeValueAsString(values));
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    // ── Reading the chain ────────────────────────────────────────────────────────────────────────────────────

    /** A request's chain as it checks out, for the checks of a later step. Never throws: on any failure, none. */
    public View view(String tenant, UUID taskId) {
        if (tenant == null || taskId == null) {
            return View.NONE;
        }
        try {
            List<IntentBindingEntity> chain = rows.findByWsTenantNameAndTaskIdOrderBySeqAsc(tenant, taskId);
            if (chain.isEmpty()) {
                return View.NONE;
            }
            String keyId = tasks.keyIdOf(taskId);
            byte[] key = crypto.purposeKey(keyId, BindingChain.PURPOSE);
            List<IntentBindingEntity> intact = BindingChain.intact(key, taskId, chain);
            if (intact.size() != chain.size()) {
                log.warn("Request {}: its binding chain doesn't check out after link {}; nothing past it is bound",
                        taskId, intact.size());
            }
            return new View(tenant, taskId, key, intact, chain.size() - intact.size(), crypto);
        } catch (RuntimeException e) {
            log.warn("Request {}: its binding chain couldn't be read ({}); nothing is bound", taskId,
                    e.getClass().getSimpleName());
            return View.NONE;
        }
    }

    /**
     * The steps of a request's binding trail, for the run reports: each value in the order it joined, bound or only
     * seen and why, and where it came from; never the value. Empty for a request with none. Never throws.
     */
    public Trail trail(String tenant, UUID taskId) {
        View v = view(tenant, taskId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentBindingEntity r : v.rows()) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("seq", r.getSeq());
            one.put("bound", IntentBindingEntity.BOUND.equals(r.getStatus()));
            if (r.getWhy() != null) {
                one.put("why", r.getWhy());
            }
            one.put("role", r.getRole());
            one.put("server", r.getSourceOwner());
            one.put("tool", r.getSourceTool());
            one.put("field", r.getSourcePath());
            one.put("record", r.getRecordIndex());
            if (r.getSourceCorrelation() != null) {
                one.put("correlation", r.getSourceCorrelation());
            }
            one.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(one);
        }
        return new Trail(List.copyOf(out), v.cut());
    }

    /**
     * A request's binding trail.
     *
     * @param rows each value that joined the chain and checks out
     * @param cut  how many values past a link that doesn't check out are left out (0 when the whole chain checks out)
     */
    public record Trail(List<Map<String, Object>> rows, int cut) {
    }

    /**
     * The values bound to a person's own request, for their request box: each as its kind shows it, what it is and the
     * read that brought it back. Never throws.
     */
    public List<Map<String, Object>> boundForPerson(String tenant, UUID taskId) {
        View v = view(tenant, taskId);
        List<Map<String, Object>> out = new ArrayList<>();
        Set<String> once = new HashSet<>();
        for (IntentBindingEntity r : v.rows()) {
            if (!IntentBindingEntity.BOUND.equals(r.getStatus()) || !once.add(r.getRole() + "|" + r.getValueMatch())) {
                continue;
            }
            String shown = v.open(r.getValueText());
            if (shown == null) {
                continue;
            }
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("value", shown);
            one.put("role", r.getRole());
            one.put("server", r.getSourceOwner());
            one.put("tool", r.getSourceTool());
            out.add(one);
        }
        return out;
    }

    /**
     * Build order step 113: a bound value, as its kind shows it, with the keys of the typed values it traces to.
     */
    public record Rooted(String shown, Set<String> roots) {
        @Override
        public String toString() {
            return "Rooted"; // never the value
        }
    }

    /** A request's chain as it checks out: what a later step may act on. Holds the chain's key: never shown. */
    public static final class View {

        /** No chain: nothing bound and nothing seen. */
        public static final View NONE = new View(null, null, null, List.of(), 0, null);

        private final String tenant;
        private final UUID taskId;
        private final byte[] key;
        private final List<IntentBindingEntity> rows;
        private final int cut;
        private final SecretCryptoService crypto;
        private final Map<String, IntentBindingEntity> bound = new HashMap<>();
        private final Map<String, IntentBindingEntity> seen = new HashMap<>();

        View(String tenant, UUID taskId, byte[] key, List<IntentBindingEntity> rows, int cut,
             SecretCryptoService crypto) {
            this.tenant = tenant;
            this.taskId = taskId;
            this.key = key;
            this.rows = List.copyOf(rows);
            this.cut = cut;
            this.crypto = crypto;
            for (IntentBindingEntity r : this.rows) {
                (IntentBindingEntity.BOUND.equals(r.getStatus()) ? bound : seen).putIfAbsent(r.getValueMatch(), r);
            }
        }

        /** The rows that check out, in order. */
        public List<IntentBindingEntity> rows() {
            return rows;
        }

        /** How many rows past a link that doesn't check out are left out. */
        public int cut() {
            return cut;
        }

        /** Whether anything at all joined the chain. */
        public boolean any() {
            return !rows.isEmpty();
        }

        private String match(String role, String valueKey) {
            return key == null || role == null || valueKey == null ? null
                    : BindingChain.match(key, taskId, role, valueKey);
        }

        /** Whether a value of a door's role is bound to the request. */
        public boolean bound(String role, String valueKey) {
            String m = match(role, valueKey);
            return m != null && bound.containsKey(m);
        }

        /**
         * Build order step 113: which of these typed values a bound value traces to: every one its reads came
         * through, by key, in the order given; none for a value that isn't bound, or whose trace ends at none of them.
         *
         * @param typed the keys of typed values, as the door's kind for what a request is about reads them
         */
        public Set<String> roots(String role, String valueKey, Collection<String> typed) {
            String m = match(role, valueKey);
            if (m == null || !bound.containsKey(m) || typed == null || typed.isEmpty()) {
                return Set.of();
            }
            Set<String> matches = new HashSet<>();
            for (IntentBindingEntity r : rows) {
                if (IntentBindingEntity.BOUND.equals(r.getStatus()) && m.equals(r.getValueMatch())) {
                    matches.addAll(rootMatches(r));
                }
            }
            Set<String> out = new LinkedHashSet<>();
            for (String t : typed) {
                if (!matches.isEmpty() && matches.contains(match(DoorKinds.TARGET, t))) {
                    out.add(t);
                }
            }
            return out;
        }

        /**
         * Build order step 113: each value of a door's role bound to the request, as its kind shows it, with which of
         * these typed values it traces to, in the order they were bound; a value that traces to none of them is left
         * out.
         */
        public List<Rooted> rooted(String role, Collection<String> typed) {
            Map<String, String> byMatch = new LinkedHashMap<>();
            if (typed != null) {
                typed.forEach(t -> byMatch.putIfAbsent(match(DoorKinds.TARGET, t), t));
            }
            Map<String, Set<String>> rootsOf = new LinkedHashMap<>();
            for (IntentBindingEntity r : rows) {
                if (!IntentBindingEntity.BOUND.equals(r.getStatus()) || !role.equals(r.getRole())) {
                    continue;
                }
                for (String root : rootMatches(r)) {
                    String t = byMatch.get(root);
                    if (t != null) {
                        rootsOf.computeIfAbsent(r.getValueMatch(), k -> new LinkedHashSet<>()).add(t);
                    }
                }
            }
            List<Rooted> out = new ArrayList<>();
            rootsOf.forEach((m, roots) -> {
                String shown = open(bound.get(m).getValueText());
                if (shown != null) {
                    out.add(new Rooted(shown, Collections.unmodifiableSet(roots)));
                }
            });
            return out;
        }

        private static List<String> rootMatches(IntentBindingEntity r) {
            return r.getRootMatches() == null || r.getRootMatches().isBlank() ? List.of()
                    : List.of(r.getRootMatches().split(" "));
        }

        /** Why a value an answer brought back isn't bound, when it was only seen; empty when bound or never seen. */
        public Optional<NotBound> seen(String role, String valueKey) {
            String m = match(role, valueKey);
            if (m == null || bound.containsKey(m) || !seen.containsKey(m)) {
                return Optional.empty();
            }
            return Optional.ofNullable(NotBound.of(seen.get(m).getWhy()));
        }

        /**
         * Every record a bound value came back in, in the order its reads found them: the plain values, by field name,
         * that the system writes there, which a step acting on the value must agree with; an empty one when it writes
         * none. No record for a value that isn't bound; null when one of them can't be read any more.
         */
        public List<Map<String, Object>> records(String role, String valueKey) {
            String m = match(role, valueKey);
            if (m == null || !bound.containsKey(m)) {
                return List.of();
            }
            List<Map<String, Object>> out = new ArrayList<>();
            for (IntentBindingEntity r : rows) {
                if (!IntentBindingEntity.BOUND.equals(r.getStatus()) || !m.equals(r.getValueMatch())) {
                    continue;
                }
                if (r.getRecordText() == null) {
                    out.add(Map.of());
                    continue;
                }
                String text = open(r.getRecordText());
                try {
                    if (text == null) {
                        return null;
                    }
                    out.add(Collections.unmodifiableMap(new LinkedHashMap<>(JSON.readValue(text, TEXTS))));
                } catch (JsonProcessingException e) {
                    return null;
                }
            }
            return out;
        }

        String open(String sealed) {
            if (sealed == null || crypto == null) {
                return null;
            }
            try {
                return crypto.decryptIfEncrypted(tenant, sealed);
            } catch (RuntimeException e) {
                return null;
            }
        }

        @Override
        public String toString() {
            return "Bindings.View[" + rows.size() + " rows]";
        }
    }
}
