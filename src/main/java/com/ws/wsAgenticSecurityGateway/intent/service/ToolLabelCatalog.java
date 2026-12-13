package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The tool labels for task-aware authorization (intent-authZ MVP, piece 2): what each tool and skill does, and which
 * of its inputs name its target, side, quantity or recipient.
 *
 * <p><b>Source.</b> A code-owned file, {@value #RESOURCE_PATH}, written from evidence (the tools the agents really
 * call and their real argument names). The full product proposes labels from each tool's own description and asks an
 * admin to approve them; the MVP ships static labels in the same shape.
 *
 * <p><b>Loading.</b> The file is loaded once at startup, in every intent state (a step may run in On whatever state
 * the gateway started in), and checked strictly; if anything in it is wrong the gateway refuses to start and lists
 * every problem. A label that is silently wrong could let a call through, so a loud stop is the safe failure. Steps
 * in Off never look a label up.
 *
 * <p><b>Lookup.</b> Exact and case-sensitive on (capability type, public name), the same way the capability registry
 * matches names. A TOOL or SKILL with no label gets no answer here, and later checks ask a person rather than guess.
 * Prompts and resources are never labelled in the MVP: callers treat them as reads, not as unlabelled.
 */
@Slf4j
@Component
public class ToolLabelCatalog {

    /** Where the shipped labels live on the classpath. */
    public static final String RESOURCE_PATH = "intent/tool-labels.json";

    /** The only file format version this loader understands. */
    static final int FORMAT_VERSION = 1;

    /** Lookup key: the capability type plus its exact public name. */
    public record Key(CapabilityType type, String name) {
    }

    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private final Map<Key, ToolLabel> labels;

    /**
     * Loads the labels at startup, in every intent state: a step may run in On whatever state the gateway started in.
     * A missing or broken file stops the gateway from starting.
     */
    public ToolLabelCatalog(IntentProperties properties) {
        ClassPathResource resource = new ClassPathResource(RESOURCE_PATH);
        if (!resource.exists()) {
            throw new IllegalStateException("The tool labels file " + RESOURCE_PATH + " is missing");
        }
        try (InputStream in = resource.getInputStream()) {
            this.labels = parse(in, RESOURCE_PATH);
        } catch (IOException e) {
            throw new IllegalStateException("The tool labels file " + RESOURCE_PATH + " could not be read: "
                    + e.getMessage(), e);
        }
        long skills = labels.keySet().stream().filter(k -> k.type() == CapabilityType.SKILL).count();
        log.info("Tool labels loaded: {} tools, {} skills, from {}", labels.size() - skills, skills, RESOURCE_PATH);
    }

    /**
     * The label for this capability, if it has one. Exact, case-sensitive match on type and public name.
     *
     * <p>Empty for a TOOL or SKILL means unlabelled (ask a person). Empty for a PROMPT or RESOURCE means nothing: they
     * are never labelled in the MVP and count as reads.
     */
    public Optional<ToolLabel> find(CapabilityType type, String publicName) {
        if (type == null || publicName == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(labels.get(new Key(type, publicName)));
    }

    /**
     * Whether a label still fits the tool as registered (M1): every input it names is one the tool's input schema
     * declares. A label that names no input always fits; a schema that can't be read fits no label that names one.
     * A label that doesn't fit counts as no review at all.
     */
    public static boolean matchesSchema(ToolLabel label, String inputSchema) {
        if (label == null) {
            return false;
        }
        List<String> needed = label.labelledArguments();
        if (needed.isEmpty()) {
            return true;
        }
        Set<String> inputs = IntentFactsService.schemaInputNames(inputSchema);
        return inputs != null && inputs.containsAll(needed);
    }

    /** How many labels are loaded. */
    public int size() {
        return labels.size();
    }

    /** Every loaded label, in file order. */
    public Collection<ToolLabel> all() {
        return labels.values();
    }

    // ── Loading and checking ─────────────────────────────────────────────────────────────────────────

    /**
     * The file exactly as written. Boxed fields so a missing value can be told apart from false. {@code about} is a
     * free-text header for people reading the file (JSON has no comments); it is not used.
     */
    record RawFile(Integer version, String about, List<RawLabel> labels) {
    }

    record RawLabel(CapabilityType type, String name, ToolEffect effect,
                    String targetArg, Boolean targetIsList,
                    String sideArg, String quantityArg, String recipientArg,
                    Boolean outsideContent, String note) {
    }

    /**
     * Reads and checks a labels file. Returns the labels keyed by (type, public name), in file order.
     *
     * @throws IllegalStateException if the file can't be read as a labels file, or if any label is wrong; the message
     *                               lists every problem found, not just the first
     */
    static Map<Key, ToolLabel> parse(InputStream in, String source) {
        RawFile file;
        try {
            file = MAPPER.readValue(in, RawFile.class);
        } catch (IOException e) {
            throw new IllegalStateException("Tool labels in " + source + " could not be read: "
                    + firstLine(e.getMessage()), e);
        }
        if (file == null) {
            throw new IllegalStateException("Tool labels in " + source + " are empty");
        }

        List<String> problems = new ArrayList<>();
        if (file.version() == null || file.version() != FORMAT_VERSION) {
            problems.add("version must be " + FORMAT_VERSION + " (found " + file.version() + ")");
        }
        if (file.labels() == null || file.labels().isEmpty()) {
            problems.add("the file has no labels");
        }

        Map<Key, ToolLabel> out = new LinkedHashMap<>();
        List<RawLabel> raw = file.labels() == null ? List.of() : file.labels();
        for (int i = 0; i < raw.size(); i++) {
            RawLabel r = raw.get(i);
            String where = "label #" + (i + 1) + describe(r);
            if (r == null) {
                problems.add(where + ": is empty");
                continue;
            }
            List<String> own = check(r);
            own.forEach(p -> problems.add(where + ": " + p));
            if (!own.isEmpty()) {
                continue;
            }
            Key key = new Key(r.type(), r.name());
            if (out.containsKey(key)) {
                problems.add(where + ": is labelled more than once");
                continue;
            }
            out.put(key, new ToolLabel(r.type(), r.name(), r.effect(),
                    r.targetArg(), Boolean.TRUE.equals(r.targetIsList()),
                    r.sideArg(), r.quantityArg(), r.recipientArg(),
                    r.outsideContent(), r.note()));
        }

        if (!problems.isEmpty()) {
            throw new IllegalStateException("Tool labels in " + source + " are invalid:\n - "
                    + String.join("\n - ", problems));
        }
        return Collections.unmodifiableMap(out); 
    }

    /** Every problem with one label, in plain words. Empty when the label is good. */
    private static List<String> check(RawLabel r) {
        List<String> p = new ArrayList<>();

        // Type: MCP tools and A2A skills only. Prompts and resources count as reads in the MVP and carry no label.
        if (r.type() == null) {
            p.add("type is missing (TOOL or SKILL)");
        } else if (r.type() == CapabilityType.PROMPT || r.type() == CapabilityType.RESOURCE) {
            p.add("type " + r.type() + " can't be labelled: in the MVP prompts and resources count as reads");
        }

        // Name: the exact public name. No wildcards, so a label can never cover a tool nobody looked at.
        if (r.name() == null) {
            p.add("name is missing");
        } else if (!isPlainVisible(r.name())) {
            p.add("name must be the exact public name: plain visible characters only, no spaces");
        } else if (r.name().indexOf('*') >= 0 || r.name().indexOf('?') >= 0) {
            p.add("name must be exact; wildcards aren't supported");
        }

        if (r.effect() == null) {
            p.add("effect is missing (READ, WRITE or SEND)");
        }
        if (r.outsideContent() == null) {
            p.add("outsideContent must be stated (true or false)");
        }

        // Argument names: exact, and each argument plays at most one role.
        Set<String> used = new HashSet<>();
        checkArg(p, used, "targetArg", r.targetArg());
        checkArg(p, used, "sideArg", r.sideArg());
        checkArg(p, used, "quantityArg", r.quantityArg());
        checkArg(p, used, "recipientArg", r.recipientArg());

        boolean list = Boolean.TRUE.equals(r.targetIsList());
        if (list && r.targetArg() == null) {
            p.add("targetIsList needs a targetArg");
        }

        // Roles must make sense for what the capability is and does.
        if (r.type() == CapabilityType.SKILL) {
            if (r.targetArg() != null || r.sideArg() != null || r.quantityArg() != null
                    || r.recipientArg() != null || list) {
                p.add("a skill carries only free text, so it can't name argument roles");
            }
        } else if (r.type() == CapabilityType.TOOL && r.effect() != null) {
            switch (r.effect()) {
                case READ -> {
                    if (r.sideArg() != null || r.quantityArg() != null || r.recipientArg() != null) {
                        p.add("a read may name only a target (no sideArg, quantityArg or recipientArg)");
                    }
                }
                case WRITE -> {
                    if (r.targetArg() == null) {
                        p.add("a write must name its target (targetArg)");
                    }
                    if (r.recipientArg() != null) {
                        p.add("a write may not name a recipient; a tool that sends is a SEND");
                    }
                }
                case SEND -> {
                    if (r.recipientArg() == null) {
                        p.add("a send must name its recipient (recipientArg)");
                    }
                    if (r.sideArg() != null || r.quantityArg() != null) {
                        p.add("a send may not name a side or quantity");
                    }
                }
            }
        }
        return p;
    }

    private static void checkArg(List<String> p, Set<String> used, String role, String arg) {
        if (arg == null) {
            return;
        }
        if (!isPlainVisible(arg)) {
            // A hidden character here would make the label look up an argument no call carries, silently
            // switching off the check for this role. Refuse it.
            p.add(role + " must be an exact argument name: plain visible characters only, no spaces");
            return;
        }
        if (!used.add(arg)) {
            p.add("argument '" + arg + "' is used for more than one role");
        }
    }

    /**
     * True when the text is non-empty and every character is visible plain ASCII ({@code !} to {@code ~}). Rules out
     * spaces and also characters that look like nothing or like a space (non-breaking and zero-width spaces, byte
     * order marks, control characters), which could make two names that look the same differ.
     */
    private static boolean isPlainVisible(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '!' || c > '~') {
                return false;
            }
        }
        return true;
    }

    private static String describe(RawLabel r) {
        if (r == null) {
            return "";
        }
        return " (" + (r.type() == null ? "?" : r.type()) + " " + (r.name() == null ? "?" : r.name()) + ")";
    }

    private static String firstLine(String message) {
        if (message == null) {
            return "unknown error";
        }
        int nl = message.indexOf('\n');
        return nl < 0 ? message : message.substring(0, nl);
    }
}
